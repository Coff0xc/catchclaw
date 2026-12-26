package cli

import (
	"bytes"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

func seedRefundDelta(t *testing.T, path string) *stream.Store {
	t.Helper()
	_, policy := readRefundPolicy(t)
	store := seedRefundIndex(t, path)
	packets := scaleFacts(0, 2)
	for i, source := range []string{"task-instances", "business-approvals", "tool-runtime", "business-ledger"} {
		appendRefund(t, store, source, refundExport(t, policy, source, "delta-"+source, historyTime("10:10:00"), packets[i]))
	}
	index, err := store.BuildTaskIndex(t.Context())
	if err != nil || index.Blocks != 3 {
		t.Fatalf("wanted independent baseline components: %+v, %v", index, err)
	}
	if _, err := store.PreloadTaskIndex(t.Context(), index.CompressedBytes); err != nil {
		t.Fatal(err)
	}
	return store
}

// The independent event path checks the selected count, generation and coverage.
// CompareFull also verifies the complete report against every visible fact.
func checkRefundDelta(t *testing.T, store *stream.Store, task, known, path string) stream.Snapshot {
	t.Helper()
	read := func(eventOnly bool) (stream.Snapshot, string) {
		t.Helper()
		var timing stream.QueryTiming
		got, err := store.QueryWithOptions(t.Context(), task, historyTime("10:10:00"), historyTime(known),
			stream.QueryOptions{EventOnly: eventOnly, CompareFull: true, Timing: &timing})
		if err != nil {
			t.Fatalf("%s at %s: %v", task, known, err)
		}
		return got, timing.Path
	}
	got, actual := read(false)
	want, event := read(true)
	if actual != path || event != "event" || !got.ComparedFullReplay || !reflect.DeepEqual(got, want) {
		t.Fatalf("%s wanted %s with %d observations, got %s with %d", task, path, want.SelectedFacts, actual, got.SelectedFacts)
	}
	page, err := got.FirstPage()
	if err != nil {
		t.Fatal(err)
	}
	var reused stream.QueryTiming
	other, err := store.PageWithReuse(t.Context(), task, historyTime("10:10:00"), historyTime(known),
		stream.QueryOptions{CompareFull: true, Timing: &reused})
	if err != nil || reused.Path != actual || !reflect.DeepEqual(page, other) {
		t.Fatalf("opt-in page changed the result for %s at %s via %s: %v", task, known, reused.Path, err)
	}
	return got
}

func TestRefundTaskDeltaBridgeReplayAndRestart(t *testing.T) {
	_, policy := readRefundPolicy(t)
	path := filepath.Join(t.TempDir(), "refund.db")
	store := seedRefundDelta(t, path)
	defer store.Close()
	const before, bridgeAt, after = "10:10:00", "10:12:00", "10:13:00"
	original := checkRefundDelta(t, store, "T-17", before, "preloaded")
	// The new ledger row only names the other component's child. The old
	// parent task and T-17 must both lose eligibility through indirect edges.
	bridge := refundExport(t, policy, "business-ledger", "bridge", historyTime(bridgeAt), []any{
		map[string]any{"event_id": "bridge", "task_id": scaleTask(0) + "/child", "transaction_id": "tx-1",
			"observed_at": historyTime("10:08:00"), "status": "settled", "object_ref": "order-other",
			"currency": "CNY", "amount_minor": 6000, "fields": []string{"refund_amount"}},
	})
	conflict := bytes.Replace(refundFixture(t, "business-ledger"), []byte("6000"), []byte("6500"), 1)
	if _, err := store.AppendBatch([]stream.Export{{Source: "business-ledger", Data: bridge},
		{Source: "business-ledger", Data: conflict}}, historyTime("10:20:00")); err == nil {
		t.Fatal("conflicting page unexpectedly committed")
	}
	if got := checkRefundDelta(t, store, "T-17", bridgeAt, "preloaded"); got.Generation != original.Generation {
		t.Fatal("failed batch advanced the generation")
	}
	commit := appendRefund(t, store, "business-ledger", bridge)
	if replay := appendRefund(t, store, "business-ledger", bridge); !replay.Replayed || replay.Generation != commit.Generation {
		t.Fatal("redelivery changed the generation")
	}
	if prior := checkRefundDelta(t, store, "T-17", before, "tail"); !reflect.DeepEqual(original.Report, prior.Report) {
		t.Fatal("late alias changed an earlier knowledge cutoff")
	}
	if changed := checkRefundDelta(t, store, "T-17", bridgeAt, "delta"); !slices.Contains(changed.Report.ReasonCodes, "transaction_terminal_conflict") {
		t.Fatal("cross-task terminal conflict missing")
	}
	checkRefundDelta(t, store, scaleTask(0), bridgeAt, "delta")
	checkRefundDelta(t, store, scaleTask(1), bridgeAt, "preloaded")
	revoke := refundExport(t, policy, "business-approvals", "late-revoke", historyTime(after), []any{
		map[string]any{"event_id": "late-revoke", "task_id": "T-17", "authorization_id": "approval-T-17",
			"decision": "revoked", "fields": nil, "observed_at": historyTime("10:00:30")},
	})
	// A multi-page transaction can mix replays, a revocation and observations
	// delivered out of chronological order. Coverage must span every commit.
	newTask := refundExport(t, policy, "task-instances", "new-task", historyTime(before), scaleFacts(2, 3)[0])
	commits, err := store.AppendBatch([]stream.Export{{Source: "business-approvals", Data: revoke},
		{Source: "business-ledger", Data: bridge}, {Source: "task-instances", Data: newTask}}, historyTime("10:20:00"))
	if err != nil || len(commits) != 3 || !commits[1].Replayed || commits[2].Generation != commit.Generation+2 {
		t.Fatalf("unexpected batch: %+v %v", commits, err)
	}
	if revoked := checkRefundDelta(t, store, "T-17", after, "delta"); !slices.Contains(revoked.Report.ReasonCodes, "authorization_revoked_at_attempt") {
		t.Fatal("missed late revocation")
	}
	checkRefundDelta(t, store, scaleTask(2), after, "event")
	checkRefundDelta(t, store, scaleTask(1), after, "preloaded")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := stream.OpenForTaskIndex(path, policy, refundScope)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	checkRefundDelta(t, reader, "T-17", after, "delta")
	checkRefundDelta(t, reader, scaleTask(0), after, "delta")
	checkRefundDelta(t, reader, scaleTask(1), after, "block")
	if _, err := reader.BuildTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, task := range []string{"T-17", scaleTask(0), scaleTask(1), scaleTask(2)} {
		checkRefundDelta(t, reader, task, after, "block")
	}
}

func TestRefundTaskDeltaRereadsGlobalSources(t *testing.T) {
	store := seedRefundDelta(t, filepath.Join(t.TempDir(), "refund.db"))
	defer store.Close()
	const before, after = "10:10:00", "10:15:00"
	baseline := checkRefundDelta(t, store, "T-17", after, "preloaded")
	updated := bytes.ReplaceAll(refundFixture(t, "effective-permissions"), []byte("10:00:00Z"), []byte("10:00:10Z"))
	updated = bytes.ReplaceAll(updated, []byte("permissions-1"), []byte("permissions-2"))
	updated = bytes.ReplaceAll(updated, []byte("delegated-over-budget-"), []byte("changed-"))
	appendRefund(t, store, "effective-permissions", updated)
	changed := checkRefundDelta(t, store, "T-17", after, "preloaded")
	if reflect.DeepEqual(baseline.Report, changed.Report) || slices.Contains(baseline.Report.ReasonCodes, "authorization_revision_mismatch") ||
		!slices.Contains(changed.Report.ReasonCodes, "authorization_revision_mismatch") {
		t.Fatal("new global permission evidence did not change the report")
	}
	signal := stream.SourceSignal{SourceID: "tool-runtime", State: "gap", At: historyTime("10:04:00"),
		KnownAt: historyTime("10:11:00"), EvidenceRef: "gap"}
	if _, err := store.Mark(signal); err != nil {
		t.Fatal(err)
	}
	signal.State, signal.At, signal.KnownAt, signal.EvidenceRef = "reconciled", historyTime("10:06:00"), historyTime("10:13:00"), "restored"
	if _, err := store.Mark(signal); err != nil {
		t.Fatal(err)
	}
	for _, task := range []string{"T-17", scaleTask(0), scaleTask(1)} {
		for _, want := range []struct {
			at   string
			gaps int
		}{{before, 0}, {"10:12:00", 1}, {after, 0}} {
			got := checkRefundDelta(t, store, task, want.at, "preloaded")
			if len(got.Gaps) != want.gaps {
				t.Fatalf("coverage mismatch for %s at %s", task, want.at)
			}
		}
	}
}

func TestRefundTaskDeltaMixedFixture(t *testing.T) {
	_, policy := readRefundPolicy(t)
	path := filepath.Join(t.TempDir(), "refund.db")
	store := seedRefundDelta(t, path)
	defer store.Close()
	before := checkRefundDelta(t, store, scaleTask(0), "10:10:00", "preloaded")
	revocation := mixedExports(t, policy)[0]
	appendRefund(t, store, "business-approvals", revocation)
	after := checkRefundDelta(t, store, scaleTask(0), "10:10:00", "tail")
	other := checkRefundDelta(t, store, scaleTask(1), "10:10:00", "preloaded")
	for _, got := range []stream.Snapshot{before, after, other} {
		if got.Decision != "violated" || got.Report.TransactionCount != 32 || got.Report.GrossMinor == nil || *got.Report.GrossMinor != 3200 {
			t.Fatalf("unexpected page: %v", got.Report.ReasonCodes)
		}
		revoked := slices.Contains(got.Report.ReasonCodes, "authorization_revoked_at_attempt")
		if revoked != (got.SelectedFacts == 101) || revoked != (got.Report.RootTaskID == scaleTask(0) && got.Generation == after.Generation) {
			t.Fatalf("incorrect authorization for %s: %v", got.Report.RootTaskID, got.Report.ReasonCodes)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	writer, err := stream.Open(path, policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if replay := appendRefund(t, writer, "business-approvals", revocation); !replay.Replayed || replay.Generation != after.Generation {
		t.Fatal("restarted writer failed to deduplicate the source run")
	}
	restarted := checkRefundDelta(t, writer, scaleTask(0), "10:10:00", "tail")
	if !reflect.DeepEqual(restarted, after) {
		t.Fatal("restart or redelivery changed the selected evidence")
	}
	gap := stream.SourceSignal{SourceID: "business-ledger", State: "gap", At: historyTime("10:04:00"), KnownAt: historyTime("10:06:00"), EvidenceRef: "witness"}
	for i := range 2 {
		if commit, err := writer.Mark(gap); err != nil || commit.Replayed != (i == 1) || commit.Generation != after.Generation+1 {
			t.Fatalf("unexpected replayed coverage: %+v %v", commit, err)
		}
	}
	if checked := checkRefundDelta(t, writer, scaleTask(0), "10:10:00", "tail"); len(checked.Gaps) != 1 {
		t.Fatal("coverage redelivery lost the gap")
	}
}

func TestRefundTaskDeltaConcurrentRevokeAndCoverage(t *testing.T) {
	_, policy := readRefundPolicy(t)
	path := filepath.Join(t.TempDir(), "refund.db")
	seed := seedRefundDelta(t, path)
	base := checkRefundDelta(t, seed, scaleTask(0), "10:10:00", "preloaded").Generation
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := stream.OpenForTaskIndex(path, policy, refundScope)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := historyTime("10:10:00")
	ctx := t.Context()
	read := func(id int) error {
		var timing stream.QueryTiming
		got, err := store.QueryWithOptions(ctx, scaleTask(id), at, at, stream.QueryOptions{ReadSegments: true, CompareFull: true, Timing: &timing})
		if err != nil {
			return err
		}
		revoked := id == 0 && got.Generation > base
		gap := got.Generation == base+2
		path := "segment"
		if revoked {
			path = "tail"
		}
		if !got.ComparedFullReplay || got.Generation < base || got.Generation > base+3 || (len(got.Gaps) > 0) != gap ||
			revoked != slices.Contains(got.Report.ReasonCodes, "authorization_revoked_at_attempt") || timing.Path != path {
			return fmt.Errorf("task %d generation %d: unexpected %s with %d gaps and %v", id, got.Generation, timing.Path, len(got.Gaps), got.Report.ReasonCodes)
		}
		return nil
	}
	const n = 20
	var ready, done sync.WaitGroup
	gate := make(chan struct{})
	ready.Add(n)
	errs := make(chan error, n)
	for worker := range n {
		done.Go(func() {
			ready.Done()
			<-gate
			for i := range 3 {
				if err := read((i + worker) % 2); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	revocations := mixedExports(t, policy)[0]
	ready.Wait()
	close(gate)
	if _, err := store.Append("business-approvals", revocations, historyTime("10:20:00")); err != nil {
		t.Error(err)
	}
	for _, state := range []string{"gap", "reconciled"} {
		when := historyTime("10:04:00")
		if state == "reconciled" {
			when = historyTime("10:06:00")
		}
		if _, err := store.Mark(stream.SourceSignal{SourceID: "business-ledger", State: state, At: when, KnownAt: when, EvidenceRef: state}); err != nil {
			t.Error(err)
		}
	}
	done.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	for i := range 2 {
		if err := read(i); err != nil {
			t.Error(err)
		}
	}
}

func TestRefundTaskPageReuseIsExplicit(t *testing.T) {
	_, policy := readRefundPolicy(t)
	store := seedRefundDelta(t, filepath.Join(t.TempDir(), "reuse.db"))
	defer store.Close()
	appendRefund(t, store, "business-approvals", mixedExports(t, policy)[0])
	at := historyTime("10:10:00")
	ordinary := func() stream.Page {
		t.Helper()
		var timing stream.QueryTiming
		snapshot, err := store.QueryWithOptions(t.Context(), scaleTask(0), at, at, stream.QueryOptions{Timing: &timing})
		if err != nil || timing.Path != "tail" || timing.TailState != "" {
			t.Fatalf("unexpected shared state in ordinary query: %+v %v", timing, err)
		}
		page, err := snapshot.FirstPage()
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	want := ordinary()
	for _, state := range []string{"load", "reuse"} {
		var timing stream.QueryTiming
		page, err := store.PageWithReuse(t.Context(), scaleTask(0), at, at, stream.QueryOptions{Timing: &timing})
		if err != nil || timing.TailState != state || !reflect.DeepEqual(want, page) || !reflect.DeepEqual(want, ordinary()) {
			t.Fatalf("unexpected opt-in or rollback behavior: %+v %v", timing, err)
		}
	}
	if _, err := store.PageWithReuse(t.Context(), scaleTask(0), at, at, stream.QueryOptions{EventOnly: true}); err == nil {
		t.Fatal("combined event-only and opt-in reuse")
	}
}
