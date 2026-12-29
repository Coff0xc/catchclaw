package stream

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// One fresh, local, synthetic store. Header order differs from clock order.
// Several runs share each timestamp; no input file or database is accepted.
func visibilityStore(t testing.TB, n int) (*Store, time.Time) {
	t.Helper()
	scope := ingest.Scope{Environment: "unit", Connector: "refund"}
	policy := ingest.Policy{Schema: ingest.PolicySchema, TenantID: "trusted", Region: "eu-demo",
		DataClass: "synthetic", Purpose: "risk_assessment", Sources: []ingest.Source{
			{ID: "tasks", Schema: ingest.BehaviorTasksSchema, Scope: scope},
			{ID: "grants", Schema: ingest.BehaviorGrantsSchema, Scope: scope},
			{ID: "attempts", Schema: ingest.BehaviorInvocationsSchema, Scope: scope},
			{ID: "ledger", Schema: ingest.BehaviorLedgerSchema, Scope: scope},
		}}
	path := filepath.Join(t.TempDir(), "visibility.db")
	s, err := Open(path, policy, scope, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if n < 0 || n > 3007 {
		t.Fatal("unexpected synthetic source count")
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		for i := range n {
			name := fmt.Sprintf("synthetic-%04d", i)
			end := time.Unix(100+int64(i/4), 0).UTC()
			run := ingest.SourceRun{
				Schema: ingest.SourceRunSchema, RunID: evidence.HashBytes([]byte(name)), TenantID: policy.TenantID,
				Region: policy.Region, SourceID: "tasks", Scope: scope, Format: ingest.BehaviorTasksSchema,
				BatchID: name, Mode: "full", StartedAt: &end, EndedAt: &end, Completeness: "complete",
				DataClass: policy.DataClass, Purpose: policy.Purpose, InputDigest: evidence.HashBytes([]byte("input-" + name)),
			}
			fields, err := json.Marshal(ingest.BehaviorTask{TaskID: name, DeploymentID: "service", ActorRef: "local"})
			if err != nil {
				return err
			}
			fact := ingest.Observation{ID: "observation-" + name, SourceRunID: run.RunID, ExternalEventID: name, Revision: "1",
				ObservedAt: &end, IngestedAt: end, Scope: scope, Kind: ingest.BehaviorTaskKind, Facts: fields}
			if _, err := persistRun(tx, ingest.Batch{Run: run, Observations: []ingest.Observation{fact}}, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() >= 100_000_000 {
		t.Fatal("synthetic fixture exceeded its size limit")
	}
	t.Logf("synthetic runs=%d db_bytes=%d", n, info.Size())
	return s, time.Unix(100+int64((n-1)/4), 0).UTC()
}

// Compare the sequential checkpoint reader with a dynamic directory miss
// and a moving cutoff (one miss followed by equivalent clock prefixes).
func BenchmarkRefundVisibility(b *testing.B) {
	for _, n := range []int{428, 3007} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			s, at := visibilityStore(b, n)
			for _, shape := range []string{"dense", "sparse"} {
				last, want := at, n
				if shape == "sparse" {
					want = n / 64 * 4
					last = time.Unix(100+int64((want-1)/4), 0).UTC()
				}
				for _, mode := range []string{"clock", "dynamic", "moving64"} {
					b.Run(shape+"/"+mode, func(b *testing.B) {
						b.ReportAllocs()
						ctx := b.Context()
						s.visible.Store(nil)
						err := s.db.View(func(tx *bolt.Tx) error {
							generation := tx.Bucket(metaBucket).Sequence()
							i := 0
							for b.Loop() {
								known := last.Add(time.Duration(i%64) * time.Nanosecond)
								cutoff := sortableTime(known)
								var got *runSnapshot
								var err error
								switch mode {
								case "clock":
									got, err = s.readVisibleRuns(ctx, tx, generation, cutoff)
								case "dynamic":
									got, err = s.readDynamicRuns(ctx, tx, generation, cutoff, nil, false)
								case "moving64":
									got, err = s.visibleRuns(ctx, tx, generation, known, nil)
								}
								if err != nil {
									return err
								}
								if len(got.batches) != want || len(got.positions) != want || got.cutoff != cutoff {
									return fmt.Errorf("wrong directory")
								}
								i++
							}
							return nil
						})
						if err != nil {
							b.Fatal(err)
						}
					})
				}
			}
		})
	}
}

// Both sides run the ordinary dynamic page query. Clearing only the source
// directory simulates exact-cutoff misses without caching any business output.
func BenchmarkRefundVisibilityPage(b *testing.B) {
	for _, n := range []int{428, 3007} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			s, at := visibilityStore(b, n)
			for _, mode := range []string{"miss", "moving64"} {
				b.Run(mode, func(b *testing.B) {
					ctx := b.Context()
					s.visible.Store(nil)
					b.ReportAllocs()
					i := 0
					for b.Loop() {
						if mode == "miss" {
							s.visible.Store(nil)
						}
						known := at.Add(time.Duration(i%64) * time.Nanosecond)
						task := fmt.Sprintf("synthetic-%04d", i%n)
						snap, err := s.Query(ctx, task, at, known, false)
						if err != nil {
							b.Fatal(err)
						}
						page, err := snap.FirstPage()
						if err != nil || page.RootTaskID != task || !page.KnownAt.Equal(known) || snap.SelectedFacts != 1 {
							b.Fatalf("unexpected dynamic result: %v", err)
						}
						if _, err = json.Marshal(page); err != nil {
							b.Fatal(err)
						}
						i++
					}
				})
			}
		})
	}
}
