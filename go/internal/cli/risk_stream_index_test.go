package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	bolt "go.etcd.io/bbolt"
)

func seedRefundIndex(t *testing.T, path string) *stream.Store {
	t.Helper()
	_, policy := readRefundPolicy(t)
	store, err := stream.Open(path, policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"business-ledger", "tool-runtime", "effective-permissions", "task-instances", "directory", "approved-tasks", "business-approvals"} {
		appendRefund(t, store, source, refundFixture(t, source))
	}
	return store
}

func checkRefundIndex(t *testing.T, store *stream.Store, path, at, known string) stream.Snapshot {
	t.Helper()
	var timing stream.QueryTiming
	query := func(events bool) stream.Snapshot {
		got, err := store.QueryWithOptions(t.Context(), "T-17", historyTime(at), historyTime(known), stream.QueryOptions{
			CompareFull: true, EventOnly: events, Timing: &timing,
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	want := query(true)
	got := query(false)
	if timing.Path != path || !reflect.DeepEqual(got, want) {
		t.Fatalf("wanted %s with %d facts, got %s with %d facts", path, want.SelectedFacts, timing.Path, got.SelectedFacts)
	}
	return got
}

func TestRefundTaskIndexCutoffsAndRollback(t *testing.T) {
	_, policy := readRefundPolicy(t)
	path := filepath.Join(t.TempDir(), "refund.db")
	store := seedRefundIndex(t, path)
	defer store.Close()
	checkRefundIndex(t, store, "event", "10:10:00", "10:10:00")
	// An edge to another task is only visible after both cutoffs admit it.
	conflict := refundExport(t, policy, "business-ledger", "other-ledger", historyTime("10:12:00"), []any{
		map[string]any{"event_id": "other-payment", "task_id": "other-root", "transaction_id": "tx-1",
			"observed_at": historyTime("10:08:00"), "status": "settled", "object_ref": "order-other",
			"currency": "CNY", "amount_minor": 6000, "fields": []string{"refund_amount"}},
		map[string]any{"event_id": "other-earlier", "task_id": "other-root", "transaction_id": "other-tx",
			"observed_at": historyTime("10:02:00"), "status": "settled", "object_ref": "order-other",
			"currency": "CNY", "amount_minor": 100, "fields": []string{"refund_amount"}},
	})
	last := appendRefund(t, store, "business-ledger", conflict)
	built, err := store.BuildTaskIndex(t.Context())
	if err != nil || built.Generation != last.Generation || built.Blocks == 0 || built.Tasks < 3 || built.SkippedTasks != 0 {
		t.Fatalf("bad task index: %+v %v", built, err)
	}
	checkRefundIndex(t, store, "block", "10:10:00", "10:10:00")
	checkRefundIndex(t, store, "block", "10:07:00", "10:12:00")
	if _, err := store.PreloadTaskIndex(t.Context(), built.CompressedBytes-1); err == nil {
		t.Fatal("cache exceeded requested budget")
	}
	checked := checkRefundIndex(t, store, "block", "10:10:00", "10:12:00")
	if !slices.Contains(checked.Report.ReasonCodes, "transaction_terminal_conflict") {
		t.Fatal("cross-task ledger conflict was lost")
	}
	if size, err := store.PreloadTaskIndex(t.Context(), built.CompressedBytes); err != nil || size != built.CompressedBytes {
		t.Fatalf("unexpected preload: %d %v", size, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := store.BuildTaskIndex(ctx); err == nil {
		t.Fatal("canceled build succeeded")
	}
	if _, err := store.PreloadTaskIndex(ctx, built.CompressedBytes); err == nil {
		t.Fatal("canceled preload succeeded")
	}
	if _, err := store.Query(ctx, "T-17", historyTime("10:10:00"), time.Time{}, false); err == nil {
		t.Fatal("canceled query succeeded")
	}
	if c := appendRefund(t, store, "business-ledger", conflict); !c.Replayed || c.Generation != built.Generation {
		t.Fatal("building the index advanced the stream")
	}
	checkRefundIndex(t, store, "preloaded", "10:10:00", "10:12:00")
	revoke := refundExport(t, policy, "business-approvals", "late-revoke", historyTime("10:13:00"), []any{
		map[string]any{"event_id": "late-revoke", "task_id": "T-17", "authorization_id": "approval-T-17",
			"decision": "revoked", "fields": nil, "observed_at": historyTime("10:00:30")},
	})
	appendRefund(t, store, "business-approvals", revoke)
	if _, err := store.PreloadTaskIndex(t.Context(), 1<<20); err != nil {
		t.Fatal(err)
	}
	newer := checkRefundIndex(t, store, "tail", "10:10:00", "10:13:00")
	if !slices.Contains(newer.Report.ReasonCodes, "authorization_revoked_at_attempt") {
		t.Fatal("late revocation lost after generation changed")
	}
	if _, err := store.BuildTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, known := range []string{"10:10:00", "10:12:00", "10:13:00"} {
		checkRefundIndex(t, store, "block", "10:10:00", known)
	}
	if _, err := store.Mark(stream.SourceSignal{SourceID: "business-ledger", State: "gap", At: historyTime("10:04:00"),
		KnownAt: historyTime("10:13:00"), EvidenceRef: "heartbeat"}); err != nil {
		t.Fatal(err)
	}
	if got := checkRefundIndex(t, store, "block", "10:10:00", "10:13:00"); len(got.Gaps) != 1 {
		t.Fatal("missing coverage signal on reused task")
	}
	if _, err := store.BuildTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if got := checkRefundIndex(t, reader, "block", "10:10:00", "10:13:00"); len(got.Gaps) != 1 {
		t.Fatal("restart lost coverage")
	}
}

func TestRiskStreamTaskIndexCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "refund.db")
	policyPath := filepath.Join(dir, "policy.json")
	raw, policy := readRefundPolicy(t)
	if err := os.WriteFile(policyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	invoke := func(flags ...string) ([]byte, error) {
		args := []string{"stream", "--policy", policyPath, "--db", path, "--region", "eu-demo",
			"--environment", "prod-sim", "--connector", "refund-shared"}
		var output bytes.Buffer
		err := runRisk(append(args, flags...), &output, io.Discard)
		return output.Bytes(), err
	}
	if _, err := invoke("--build-task-index"); err == nil {
		t.Fatal("build created a missing database")
	}
	if _, err := invoke("--repack-task-directory"); err == nil {
		t.Fatal("directory maintenance created a missing database")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("build left a missing database initialized")
	}
	if err := seedRefundIndex(t, path).Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := invoke("--build-task-index", "--input", "-"); err == nil {
		t.Fatal("combined build and ingestion")
	}
	if _, err := invoke("--repack-task-directory"); err == nil {
		t.Fatal("directory maintenance accepted a missing index")
	}
	query := func(flags ...string) []byte {
		t.Helper()
		args := []string{"--at", "2026-12-20T10:10:00Z", "--task", "T-17", "--compare-full"}
		raw, err := invoke(append(args, flags...)...)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	reference := query()
	if !bytes.Equal(query("--checked-digest"), reference) {
		t.Fatal("checked digest changed the unindexed page")
	}
	other := policy
	other.Sources = slices.Clone(policy.Sources)
	other.Sources[0].ID = "different-source"
	if wrong, err := stream.OpenForTaskIndex(path, other, refundScope); err == nil {
		_ = wrong.Close()
		t.Fatal("indexing accepted a changed source policy")
	}
	data, err := invoke("--build-task-index")
	var report stream.TaskIndexReport
	if err != nil || json.Unmarshal(data, &report) != nil || report.Generation != 7 || report.Blocks == 0 || report.CompactTasks != 0 || report.CompactBytes != 0 {
		t.Fatalf("failed build: %s %v", data, err)
	}
	if _, err := invoke("--compact-task-directory"); err == nil {
		t.Fatal("compact layout was allowed without an index build")
	}
	data, err = invoke("--build-task-index", "--compact-task-directory")
	if err != nil || json.Unmarshal(data, &report) != nil || report.Generation != 7 || report.Blocks == 0 || report.CompactTasks != report.Tasks || report.CompactBytes == 0 {
		t.Fatalf("failed explicit compact build: %s %v", data, err)
	}
	for _, flags := range [][]string{{"--build-task-index"}, {"--input", "-"}, {"--task", "T-17"}, {"--workers", "1"}, {"--checked-digest"}} {
		if raw, err := invoke(append([]string{"--repack-task-directory"}, flags...)...); err == nil || len(raw) != 0 {
			t.Fatal("directory maintenance accepted another action", flags)
		}
	}
	// Simulate a v1-only index on an authorized, disposable database.
	legacy, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte("refund-task-compact/v1")) }); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(query(), reference) {
		t.Fatal("legacy task index changed the output")
	}
	var packed struct {
		Schema     string `json:"schema"`
		Generation uint64 `json:"generation"`
		Tasks      int    `json:"tasks"`
		Bytes      int    `json:"reference_bytes"`
	}
	if raw, err := invoke("--repack-task-directory"); err != nil || json.Unmarshal(raw, &packed) != nil || packed.Schema != "catchclaw.refund-task-compact/v1" || packed.Generation != 7 || packed.Tasks != report.Tasks || packed.Bytes != report.CompactBytes {
		t.Fatal("failed to migrate old directory", string(raw), err)
	}
	for _, flags := range [][]string{nil, {"--event-index"}, {"--read-segments"}, {"--preload-task-index-mib", "1"},
		{"--checked-digest"}, {"--checked-digest", "--event-index"}, {"--checked-digest", "--read-segments"},
		{"--checked-digest", "--preload-task-index-mib", "1"},
		{"--reuse-tail"}, {"--reuse-tail", "--read-segments"}, {"--reuse-tail", "--preload-task-index-mib", "1"}} {
		if !bytes.Equal(query(flags...), reference) {
			t.Fatal("alternative task reader changed CLI output")
		}
	}
	for _, flags := range [][]string{{"--event-index"}, {"--preload-task-index-mib", "1"}} {
		args := []string{"--at", "2026-12-20T10:10:00Z", "--task", "T-17", "--read-segments"}
		if _, err := invoke(append(args, flags...)...); err == nil {
			t.Fatal("combined incompatible task readers")
		}
	}
	for _, flags := range [][]string{{"--event-index"}, {"--checkpoint"}, {"--input", "-"}, {"--full-report"}} {
		args := []string{"--at", "2026-12-20T10:10:00Z", "--task", "T-17", "--reuse-tail"}
		if _, err := invoke(append(args, flags...)...); err == nil {
			t.Fatal("combined incompatible reuse flags")
		}
	}
	for _, flags := range [][]string{{"--reuse-tail"}, {"--checkpoint"}, {"--input", "-"}, {"--full-report"},
		{"--build-task-index"}, {"--build-checkpoint"}, {"--repack-checkpoint"}} {
		args := []string{"--at", "2026-12-20T10:10:00Z", "--task", "T-17", "--checked-digest"}
		if page, err := invoke(append(args, flags...)...); err == nil || len(page) != 0 {
			t.Fatal("accepted incompatible checked digest flags", flags)
		}
	}
	var standard stream.TaskIndexReport
	if raw, err := invoke("--build-task-index"); err != nil || json.Unmarshal(raw, &standard) != nil || standard.CompactTasks != 0 || standard.CompactBytes != 0 || !bytes.Equal(query(), reference) {
		t.Fatal("ordinary rebuild retained the optional layout", string(raw), err)
	}
	// Only the disposable index in this temporary store is damaged.
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte("refund-task-compact/v1")) != nil {
			return fmt.Errorf("ordinary rebuild retained the compact bucket")
		}
		blocks := tx.Bucket([]byte("refund-task-blocks/v1"))
		key, _ := blocks.Cursor().First()
		return blocks.Put(bytes.Clone(key), []byte("damaged"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.PreloadTaskIndex(t.Context(), 1<<20); err == nil {
		t.Fatal("preloaded a damaged block")
	}
	checkRefundIndex(t, store, "event", "10:10:00", "10:10:00")
}

func TestRefundTaskIndexRejectsUnrelatedStore(t *testing.T) {
	_, policy := readRefundPolicy(t)
	path := filepath.Join(t.TempDir(), "unrelated.db")
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucket([]byte("existing"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if unexpected, err := stream.OpenForTaskIndex(path, policy, refundScope); err == nil {
		_ = unexpected.Close()
		t.Fatal("initialized a stream over an unrelated store")
	}
	check, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	if err := check.View(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte("existing")) == nil || tx.Bucket([]byte("refund-stream/v1")) != nil {
			return fmt.Errorf("unrelated store was changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRefundTaskReadersSeeOnlyCommittedGenerations(t *testing.T) {
	store := seedRefundIndex(t, filepath.Join(t.TempDir(), "refund.db"))
	defer store.Close()
	ctx := t.Context()
	index, err := store.BuildTaskIndex(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PreloadTaskIndex(ctx, index.CompressedBytes); err != nil {
		t.Fatal(err)
	}
	at := historyTime("10:10:00")
	const readers = 20
	var ready, done sync.WaitGroup
	ready.Add(readers)
	gate := make(chan struct{})
	errs := make(chan error, readers)
	for range readers {
		done.Go(func() {
			ready.Done()
			<-gate
			for range 3 {
				result, err := store.Query(ctx, "T-17", at, at, true)
				if err != nil {
					errs <- err
					return
				}
				if (result.Generation != index.Generation || len(result.Gaps) != 0) &&
					(result.Generation != index.Generation+1 || len(result.Gaps) != 1) {
					errs <- fmt.Errorf("mixed refunds and source coverage at generation %d", result.Generation)
					return
				}
			}
		})
	}
	ready.Wait()
	close(gate)
	_, err = store.Mark(stream.SourceSignal{SourceID: "business-ledger", State: "gap", At: at, KnownAt: at, EvidenceRef: "heartbeat"})
	done.Wait()
	close(errs)
	if err != nil {
		t.Fatal(err)
	}
	for err := range errs {
		t.Error(err)
	}
	checkRefundIndex(t, store, "preloaded", "10:10:00", "10:10:00")
}
