package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

// A temporary high-batch-count fixture, never an existing DB. Each root
// exercises the same 100-row structure and 32 posted refunds as the large run.
// Independent, single-task batches increase source visibility, not task size.
func refundPhaseStore(t testing.TB, runs int) *stream.Store {
	t.Helper()
	return refundPhaseFixture(t, filepath.Join(t.TempDir(), "query-phases.db"), runs)
}

// Produce a stable first-page witness from complete replay checks in the two
// small stores. The same witness distinguishes reference and optimized fact
// decoders without relying on either implementation's timing.
func TestRefundCanonicalReadWitness(t *testing.T) {
	for _, runs := range []int{428, 3007} {
		t.Run(fmt.Sprint(runs), func(t *testing.T) {
			store := refundPhaseStore(t, runs)
			at := historyTime("10:10:00")
			hash := sha256.New()
			for _, id := range []int{0, 3, tailReaders - 1} {
				for _, known := range []time.Time{at, at.Add(32 * time.Millisecond)} {
					snap, err := store.Query(t.Context(), scaleTask(id), at, known, true)
					if err != nil {
						t.Fatal(err)
					}
					page, err := snap.FirstPage()
					if err != nil {
						t.Fatal(err)
					}
					raw, err := json.Marshal(page)
					if err != nil {
						t.Fatal(err)
					}
					_, _ = hash.Write(raw)
					_, _ = hash.Write([]byte{'\n'})
				}
			}
			t.Logf("runs=%d complete-replay-page-sha256=%x", runs, hash.Sum(nil))
		})
	}
}

func refundPhaseFixture(t testing.TB, path string, runs int) *stream.Store {
	t.Helper()
	if runs != 428 && runs != 3007 {
		t.Fatal("unexpected small fixture size")
	}
	_, policy := readRefundPolicy(t)
	store, err := stream.Open(path, policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for _, source := range []string{"directory", "approved-tasks", "effective-permissions"} {
		appendRefund(t, store, source, refundFixture(t, source))
	}
	at := historyTime("10:10:00")
	packets := scaleFacts(0, tailReaders)
	for i, source := range []string{"task-instances", "business-approvals", "tool-runtime", "business-ledger"} {
		appendRefund(t, store, source, refundExport(t, policy, source, "phase-"+source, at, packets[i]))
	}
	var batch []stream.Export
	for i := 7; i < runs; i++ {
		id := fmt.Sprintf("other-task-%d", i)
		rows := []any{map[string]any{"event_id": id, "task_id": id, "observed_at": historyTime("10:00:00"),
			"deployment_id": "support-01", "actor_ref": "agent:support"}}
		raw := refundExport(t, policy, "task-instances", id, at, rows)
		batch = append(batch, stream.Export{Source: "task-instances", Data: raw})
		if len(batch) == 128 || i == runs-1 {
			if _, err := store.AppendBatch(batch, at); err != nil {
				t.Fatal(err)
			}
			batch = nil
		}
	}
	stats, err := store.BuildTaskIndex(t.Context())
	if err != nil || stats.Generation != uint64(runs) || stats.SkippedTasks != 0 {
		t.Fatalf("unexpected index: %+v %v", stats, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() >= 100_000_000 {
		t.Fatal("oversized query phase fixture")
	}
	t.Logf("runs=%d database_bytes=%d observations=%d", runs, info.Size(), tailReaders*100+9+runs-7)
	return store
}

// Include query, the complete report digest, page encoding and a byte check.
// The parent constructs and validates the ordinary pages before either arm.
func BenchmarkRefundPhasePage(b *testing.B) {
	for _, runs := range []int{428, 3007} {
		b.Run(fmt.Sprint(runs), func(b *testing.B) {
			store := refundPhaseStore(b, runs)
			at := historyTime("10:10:00")
			var expected [tailReaders][]byte
			for id := range expected {
				got, err := store.Query(b.Context(), scaleTask(id), at, at, false)
				if err != nil || got.SelectedFacts != 100 || got.Generation != uint64(runs) {
					b.Fatalf("unexpected baseline: %v", err)
				}
				page, err := got.FirstPage()
				if err != nil || !page.MoreEvidence || len(page.Evidence) != 50 || page.TransactionCount != 32 {
					b.Fatalf("unexpected first page: %v", err)
				}
				expected[id], err = json.Marshal(page)
				if err != nil {
					b.Fatal(err)
				}
			}
			for _, order := range []string{"AB", "BA"} {
				for _, arm := range order {
					digest := "reference"
					if arm == 'B' {
						digest = "checked"
					}
					b.Run(order+"/"+digest, func(b *testing.B) {
						ctx := b.Context()
						b.ReportAllocs()
						var digestTime, pageTime, relationshipTime, evaluationTime time.Duration
						i := 0
						for b.Loop() {
							id := i % tailReaders
							var q stream.QueryTiming
							snap, err := store.QueryWithOptions(ctx, scaleTask(id), at, at, stream.QueryOptions{Timing: &q})
							if err != nil {
								b.Fatal(err)
							}
							page, err := snap.FirstPageWithTiming(&q, arm == 'B')
							if err != nil || q.Path != "block" || q.DigestPath != digest || q.TailState != "" {
								b.Fatalf("unexpected path: %+v %v", q, err)
							}
							raw, err := json.Marshal(page)
							if err != nil || !bytes.Equal(raw, expected[id]) {
								b.Fatalf("page for task %d differs: %v", id, err)
							}
							digestTime += q.ReportDigest
							pageTime += q.FirstPage
							relationshipTime += q.Relationships
							evaluationTime += q.Evaluation
							i++
						}
						b.ReportMetric(float64(digestTime)/float64(i), "digest-ns/op")
						b.ReportMetric(float64(pageTime)/float64(i), "page-ns/op")
						b.ReportMetric(float64(relationshipTime)/float64(i), "relationship-ns/op")
						b.ReportMetric(float64(evaluationTime)/float64(i), "evaluation-ns/op")
					})
				}
			}
		})
	}
}

func TestRefundPhaseHighBatchCount(t *testing.T) {
	for _, runs := range []int{428, 3007} {
		t.Run(fmt.Sprint(runs), func(t *testing.T) {
			store := refundPhaseStore(t, runs)
			checkRefundPhaseReplay(t, store, 1, uint64(runs), tailReaders*100+9+runs-7)
			at := historyTime("10:10:00")
			for _, cutoff := range []time.Time{at, at.Add(32 * time.Millisecond)} {
				var reference []byte
				for _, digest := range []string{"reference", "checked"} {
					q := stream.QueryTiming{JSON: time.Hour, SourceRead: time.Hour, DigestPath: "old"}
					begin := time.Now()
					snap, err := store.QueryWithOptions(t.Context(), scaleTask(3), at, cutoff, stream.QueryOptions{Timing: &q})
					if err != nil {
						t.Fatal(err)
					}
					page, err := snap.FirstPageWithTiming(&q, digest == "checked")
					if err != nil {
						t.Fatal(err)
					}
					encode := time.Now()
					raw, err := json.Marshal(page)
					end := time.Now()
					q.JSON = end.Sub(encode)
					if err != nil || !page.KnownAt.Equal(cutoff) || !validRefundPhases(q, end.Sub(begin), digest) {
						t.Fatalf("unexpected phase timing: %+v %v", q, err)
					}
					if reference != nil && !bytes.Equal(reference, raw) {
						t.Fatal("different reported evidence")
					}
					reference = raw
				}
			}
		})
	}
}
