package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	bolt "go.etcd.io/bbolt"
)

func compareCheckpoint(t *testing.T, store *stream.Store, task string, at, known time.Time, hit bool) stream.Page {
	t.Helper()
	replay, err := store.QueryWithOptions(t.Context(), task, at, known, stream.QueryOptions{CompareFull: true, EventOnly: true})
	if err != nil || !replay.ComparedFullReplay {
		t.Fatalf("authoritative replay: %v", err)
	}
	want, err := replay.FirstPage()
	if err != nil {
		t.Fatal(err)
	}
	want.ComparedFullReplay = false
	var timing stream.QueryTiming
	got, err := store.CheckpointPage(t.Context(), task, at, known, stream.QueryOptions{Timing: &timing})
	if err != nil || (timing.Path == "checkpoint") != hit {
		t.Fatalf("task %s via %s: %v", task, timing.Path, err)
	}
	a, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(got)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("different page for %s via %s: %v", task, timing.Path, err)
	}
	return got
}

func expectCheckpointReady(t *testing.T, s *stream.Store, at, known time.Time, want bool) {
	t.Helper()
	if ready, err := s.PrepareCheckpoint(t.Context(), at, known); err != nil || ready != want {
		t.Fatalf("source proof ready=%t, want %t: %v", ready, want, err)
	}
}

func TestRefundCheckpointExactSnapshotAndRestart(t *testing.T) {
	_, policy := readRefundPolicy(t)
	path := filepath.Join(t.TempDir(), "refund.db")
	store := seedRefundDelta(t, path)
	defer store.Close()
	at, known := historyTime("10:10:00"), historyTime("10:12:00")
	expectCheckpointReady(t, store, at, known, false)
	before := compareCheckpoint(t, store, "T-17", at, known, false)
	report, err := store.BuildCheckpoint(t.Context(), at, known)
	if err != nil || report.Tasks < 6 || report.Generation != before.Generation || report.CatalogBytes == 0 || report.Segments != 1 {
		t.Fatalf("incomplete checkpoint %+v %v", report, err)
	}
	if _, err := store.RepackCheckpoint(t.Context(), at, at); err == nil {
		t.Fatal("repacked different cutoffs")
	}
	expectCheckpointReady(t, store, at, at, false)
	expectCheckpointReady(t, store, at, known, true)
	for range 2 {
		packed, err := store.RepackCheckpoint(t.Context(), at, known)
		if err != nil || packed.Generation != report.Generation || packed.PageDigest != report.PageDigest || packed.Tasks != report.Tasks || packed.Bytes != report.Bytes {
			t.Fatalf("repack changed pages: %+v %v", packed, err)
		}
		expectCheckpointReady(t, store, at, known, true)
	}
	for _, task := range []string{"T-17", scaleTask(0), scaleTask(1), scaleTask(1) + "/child"} {
		compareCheckpoint(t, store, task, at, known, true)
	}
	compareCheckpoint(t, store, "T-17", at, at, false)
	compareCheckpoint(t, store, "T-17", at.Add(-time.Minute), known, false)
	compareCheckpoint(t, store, "T-17", at, known.Add(time.Second), false)
	compareCheckpoint(t, store, "T-17", at.In(time.FixedZone("test", -7*3600)), known, true)
	compareCheckpoint(t, store, "not-present", at, known, false)
	for _, opts := range []stream.QueryOptions{{CompareFull: true}, {EventOnly: true}} {
		var timing stream.QueryTiming
		opts.Timing = &timing
		page, err := store.CheckpointPage(t.Context(), "T-17", at, known, opts)
		if err != nil || page.ComparedFullReplay != opts.CompareFull || timing.Path == "checkpoint" {
			t.Fatal("explicit replay or event read used a checkpoint")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ready, err := store.PrepareCheckpoint(ctx, at, known); ready || err == nil {
		t.Fatal("ignored canceled source verification")
	}
	if _, err := store.BuildCheckpoint(ctx, at, at); err == nil {
		t.Fatal("canceled build published")
	}
	if _, err := store.RepackCheckpoint(ctx, at, known); err == nil {
		t.Fatal("canceled repack published")
	}
	if _, err := store.BuildCheckpoint(t.Context(), known, at); err == nil {
		t.Fatal("built inverted cutoffs")
	}
	if _, err := store.CheckpointPage(ctx, "T-17", at, known, stream.QueryOptions{}); err == nil {
		t.Fatal("ignored canceled read")
	}
	compareCheckpoint(t, store, "T-17", at, known, true)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	changed := policy
	changed.Sources = slices.DeleteFunc(slices.Clone(policy.Sources), func(source ingest.Source) bool { return source.ID == "business-ledger" })
	if denied, err := stream.Open(path, changed, refundScope, true); err == nil {
		_ = denied.Close()
		t.Fatal("old source policy accepted")
	}
	other := refundScope
	other.Connector = "different"
	if denied, err := stream.Open(path, policy, other, true); err == nil {
		_ = denied.Close()
		t.Fatal("wrong checkpoint scope accepted")
	}
	writer, err := stream.Open(path, policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	expectCheckpointReady(t, writer, at, known, true)
	compareCheckpoint(t, writer, "T-17", at, known, true)
	late := mixedExports(t, policy)[0]
	commit := appendRefund(t, writer, "business-approvals", late)
	expectCheckpointReady(t, writer, at, known, false)
	after := compareCheckpoint(t, writer, "T-17", at, known, false)
	if after.FullReportDigest == before.FullReportDigest {
		t.Fatal("unrelated source coverage was not reflected in the report digest")
	}
	if got := compareCheckpoint(t, writer, scaleTask(0), at, known, false); !slices.Contains(got.ReasonCodes, "authorization_revoked_at_attempt") {
		t.Fatal("checkpoint masked a late revocation")
	}
	current, err := writer.BuildCheckpoint(t.Context(), at, known)
	if err != nil {
		t.Fatal(err)
	}
	compareCheckpoint(t, writer, scaleTask(0), at, known, true)
	checkRefundDelta(t, writer, scaleTask(0), "10:12:00", "tail")
	conflict := bytes.Replace(refundFixture(t, "business-ledger"), []byte("6000"), []byte("6500"), 1)
	if _, err := writer.Append("business-ledger", conflict, historyTime("10:20:00")); err == nil {
		t.Fatal("conflicting import unexpectedly committed")
	}
	compareCheckpoint(t, writer, scaleTask(0), at, known, true)
	// An exact redelivery now preserves the committed transaction as well
	// as the generation. A real publication still invalidates this view.
	if replay := appendRefund(t, writer, "business-approvals", late); !replay.Replayed || replay.Generation != commit.Generation {
		t.Fatal("redelivery changed the evidence generation")
	}
	expectCheckpointReady(t, writer, at, known, true)
	compareCheckpoint(t, writer, scaleTask(0), at, known, true)
	if packed, err := writer.RepackCheckpoint(t.Context(), at, known); err != nil || packed.PageDigest != current.PageDigest {
		t.Fatalf("redelivery invalidated the current checkpoint: %v", err)
	}
	rebuilt, err := writer.BuildCheckpoint(t.Context(), at, known)
	if err != nil || current.PageDigest != rebuilt.PageDigest || current.Tasks != rebuilt.Tasks {
		t.Fatalf("redelivery changed the ordered pages: %v", err)
	}
	compareCheckpoint(t, writer, scaleTask(0), at, known, true)
	checkRefundDelta(t, writer, scaleTask(0), "10:12:00", "tail")
	signal := stream.SourceSignal{SourceID: "business-ledger", State: "gap", At: historyTime("10:02:00"), KnownAt: at, EvidenceRef: "gap"}
	if _, err := writer.Mark(signal); err != nil {
		t.Fatal(err)
	}
	expectCheckpointReady(t, writer, at, known, false)
	if _, err := writer.RepackCheckpoint(t.Context(), at, known); err == nil {
		t.Fatal("repacked a checkpoint predating a new gap")
	}
	if got := compareCheckpoint(t, writer, "T-17", at, known, false); len(got.CoverageGaps) != 1 {
		t.Fatal("coverage gap hidden")
	}
	if _, err := writer.BuildCheckpoint(t.Context(), at, known); err != nil {
		t.Fatal(err)
	}
	compareCheckpoint(t, writer, "T-17", at, known, true)
	if replay, err := writer.Mark(signal); err != nil || !replay.Replayed {
		t.Fatal("redelivery of an existing coverage marker", replay, err)
	}
	expectCheckpointReady(t, writer, at, known, true)
	compareCheckpoint(t, writer, "T-17", at, known, true)
	signal.At, signal.State, signal.EvidenceRef = historyTime("10:04:00"), "reconciled", "restored"
	if _, err := writer.Mark(signal); err != nil {
		t.Fatal(err)
	}
	if got := compareCheckpoint(t, writer, "T-17", at, known, false); len(got.CoverageGaps) != 0 {
		t.Fatal("stale coverage gap")
	}
}

func TestRefundCheckpointRejectsCorruptDerivatives(t *testing.T) {
	_, policy := readRefundPolicy(t)
	at := historyTime("10:10:00")
	for _, damage := range []string{"missing", "digest", "payload", "generation", "coverage", "rules", "format", "policy", "transaction", "scope",
		"schema", "report_schema", "tenant_id", "region", "sequence", "length", "source_headers"} {
		t.Run(damage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "refund.db")
			store := seedRefundIndex(t, path)
			if _, err := store.BuildCheckpoint(t.Context(), at, at); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			db, err := bolt.Open(path, 0o600, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.Update(func(tx *bolt.Tx) error {
				b := tx.Bucket([]byte("refund-first-pages/v1"))
				key := []byte("catalog")
				raw := bytes.Clone(b.Get(key))
				if damage == "missing" {
					return b.Delete(key)
				}
				if damage == "digest" {
					raw[0] ^= 1
					return b.Put(key, raw)
				}
				if damage == "sequence" {
					return b.SetSequence(b.Sequence() + 1)
				}
				if damage == "transaction" {
					return tx.Bucket([]byte("refund-stream/v1")).Put([]byte("legacy-marker"), []byte("legacy"))
				}
				idx := map[string]any{}
				if err := json.Unmarshal(raw[sha256.Size:], &idx); err != nil {
					return err
				}
				idx["transaction"] = tx.ID()
				switch damage {
				case "source_headers":
					// Updating the transaction seal cannot conceal a damaged
					// original header behind a previously valid checkpoint.
					runs := tx.Bucket([]byte("runs"))
					key, encoded := runs.Cursor().First()
					var row ingest.SourceRun
					if err := json.Unmarshal(encoded, &row); err != nil {
						return err
					}
					row.Cursor = "changed-source-cursor"
					bad, err := json.Marshal(row)
					if err != nil {
						return err
					}
					if err := runs.Put(bytes.Clone(key), bad); err != nil {
						return err
					}
				case "payload":
					cursor := b.Cursor()
					for id, payload := cursor.First(); id != nil; id, payload = cursor.Next() {
						if len(id) == sha256.Size {
							bad := bytes.Clone(payload)
							bad[len(bad)-1] ^= 1
							if err := b.Put(bytes.Clone(id), bad); err != nil {
								return err
							}
							break
						}
					}
				case "generation":
					idx["generation"] = 0
				case "length":
					idx["bytes"] = -1
				case "scope":
					idx["scope"] = map[string]string{"connector": "different"}
				case "format":
					idx["page_schema"] = "changed"
				default:
					idx[damage] = "changed"
				}
				updated, err := json.Marshal(idx)
				if err != nil {
					return err
				}
				digest := sha256.Sum256(updated)
				return b.Put(key, append(digest[:], updated...))
			}); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			reader, err := stream.Open(path, policy, refundScope, true)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			// No payload segments are touched by explicit source preparation.
			// A damaged segment must still be rejected on the first actual query.
			expectCheckpointReady(t, reader, at, time.Time{}, damage == "payload")
			compareCheckpoint(t, reader, "T-17", at, at, false)
			if err := reader.Close(); err != nil {
				t.Fatal(err)
			}
			writer, err := stream.OpenForTaskIndex(path, policy, refundScope)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			if _, err := writer.RepackCheckpoint(t.Context(), at, at); err == nil {
				t.Fatal("a layout change revived invalid checkpoint data")
			}
			compareCheckpoint(t, writer, "T-17", at, at, false)
		})
	}
}

func TestRefundCheckpointConcurrentInvalidation(t *testing.T) {
	_, policy := readRefundPolicy(t)
	store := seedRefundDelta(t, filepath.Join(t.TempDir(), "refund.db"))
	defer store.Close()
	at := historyTime("10:10:00")
	report, err := store.BuildCheckpoint(t.Context(), at, at)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	const workers = 20
	errs := make(chan error, workers)
	var ready, done sync.WaitGroup
	ready.Add(workers)
	gate := make(chan struct{})
	for range workers {
		done.Go(func() {
			ready.Done()
			<-gate
			if _, err := store.PrepareCheckpoint(ctx, at, at); err != nil {
				errs <- err
				return
			}
			for range 3 {
				var timing stream.QueryTiming
				p, err := store.CheckpointPage(ctx, scaleTask(0), at, at, stream.QueryOptions{Timing: &timing})
				revoked := slices.Contains(p.ReasonCodes, "authorization_revoked_at_attempt")
				if err != nil || (p.Generation != report.Generation && p.Generation != report.Generation+1) ||
					revoked != (p.Generation == report.Generation+1) || (timing.Path == "checkpoint") == revoked {
					errs <- fmt.Errorf("mixed generation %d via %s: %v", p.Generation, timing.Path, err)
					return
				}
			}
		})
	}
	late := mixedExports(t, policy)[0]
	ready.Wait()
	close(gate)
	if _, err := store.Append("business-approvals", late, historyTime("10:20:00")); err != nil {
		t.Error(err)
	}
	done.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	compareCheckpoint(t, store, scaleTask(0), at, at, false)
}

func TestRefundCheckpointPreparedFallbackTiming(t *testing.T) {
	_, policy := readRefundPolicy(t)
	path := filepath.Join(t.TempDir(), "refund.db")
	at := historyTime("10:10:00")
	ctx := t.Context()
	seed := seedRefundDelta(t, path)
	defer seed.Close()
	if _, err := seed.BuildCheckpoint(ctx, at, at); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.RepackCheckpoint(ctx, at, at); err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	writer, err := stream.OpenForTaskIndex(path, policy, refundScope)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	expectCheckpointReady(t, writer, at, at, true)
	appendRefund(t, writer, "business-approvals", mixedExports(t, policy)[0])
	expectCheckpointReady(t, writer, at, at, false)
	for _, method := range []string{"segment", "block", "preloaded"} {
		if method == "preloaded" {
			if _, err := writer.PreloadTaskIndex(ctx, 1<<20); err != nil {
				t.Fatal(err)
			}
		}
		for id := range 2 {
			task := scaleTask(id)
			want := compareCheckpoint(t, writer, task, at, at, false)
			expected := method
			if id == 0 {
				expected = "tail"
			}
			timing := stream.QueryTiming{SegmentDirectory: time.Hour, SegmentPayload: time.Hour}
			got, err := writer.CheckpointPage(ctx, task, at, at, stream.QueryOptions{ReadSegments: method == "segment", Timing: &timing})
			if err != nil || timing.Path != expected || got.FullReportDigest != want.FullReportDigest ||
				slices.Contains(got.ReasonCodes, "authorization_revoked_at_attempt") != (id == 0) {
				t.Fatalf("%s missed fallback for %s via %s: %v", method, task, timing.Path, err)
			}
			measured := timing.SegmentDirectory + timing.SegmentPayload
			if measured > timing.Relationships || (method != "segment" && measured != 0) {
				t.Fatalf("stale or overlapping segment counters for %s: %+v", method, timing)
			}
		}
	}
}

func TestRiskStreamCheckpointCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "refund.db")
	policyPath := filepath.Join(dir, "policy.json")
	raw, _ := readRefundPolicy(t)
	if err := os.WriteFile(policyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) ([]byte, error) {
		common := []string{"stream", "--policy", policyPath, "--db", path, "--environment", "prod-sim", "--region", "eu-demo", "--connector", "refund-shared"}
		var output bytes.Buffer
		err := runRisk(append(common, args...), &output, io.Discard)
		return output.Bytes(), err
	}
	const at = "2026-12-20T10:10:00Z"
	if _, err := run("--build-checkpoint", "--at", at); err == nil {
		t.Fatal("checkpoint created a missing DB")
	}
	if _, err := run("--repack-checkpoint", "--at", at); err == nil {
		t.Fatal("repack created a missing DB")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("failed checkpoint wrote a file")
	}
	if err := seedRefundIndex(t, path).Close(); err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{{"--build-checkpoint"}, {"--build-checkpoint", "--at", at, "--input", "-"},
		{"--repack-checkpoint"}, {"--repack-checkpoint", "--at", at}, {"--repack-checkpoint", "--build-checkpoint", "--at", at}, {"--repack-checkpoint", "--at", at, "--task", "T-17"},
		{"--build-checkpoint", "--at", at, "--build-task-index"}, {"--checkpoint"}, {"--checkpoint", "--input", "-", "--task", "T-17"},
		{"--build-checkpoint", "--at", at, "--known-at", "2026-12-20T10:09:59Z"},
		{"--build-checkpoint", "--at", at, "--full-report"}, {"--checkpoint", "--at", at, "--task", "T-17", "--preload-task-index-mib", "1"},
		{"--checkpoint", "--at", at, "--task", "T-17", "--region", "other"}} {
		if _, err := run(flags...); err == nil {
			t.Fatalf("accepted %v", flags)
		}
	}
	query := func(flags ...string) []byte {
		t.Helper()
		data, err := run(append([]string{"--at", at, "--task", "T-17"}, flags...)...)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	page, full, replay := query(), query("--full-report"), query("--compare-full")
	data, err := run("--build-checkpoint", "--at", at)
	var info stream.CheckpointReport
	if err != nil || json.Unmarshal(data, &info) != nil || info.Generation != 7 || info.Tasks < 2 {
		t.Fatalf("bad CLI build %s: %v", data, err)
	}
	data, err = run("--repack-checkpoint", "--at", at)
	var packed stream.CheckpointReport
	if err != nil || json.Unmarshal(data, &packed) != nil || packed.PageDigest != info.PageDigest || packed.Generation != 7 || packed.Tasks != info.Tasks {
		t.Fatalf("bad CLI repack %s: %v", data, err)
	}
	if !bytes.Equal(page, query("--checkpoint")) || !bytes.Equal(page, query("--checkpoint", "--event-index")) ||
		!bytes.Equal(full, query("--checkpoint", "--full-report")) || !bytes.Equal(replay, query("--checkpoint", "--compare-full")) {
		t.Fatal("new CLI options changed report bytes")
	}
}
