package stream

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

func redeliveryAt(sec int64) time.Time { return time.Unix(sec, 0).UTC() }

func redeliveryGrant(t testing.TB, s *Store, task, batch string, end time.Time) Export {
	t.Helper()
	row := map[string]any{"event_id": batch, "observed_at": redeliveryAt(160), "task_id": task,
		"authorization_id": "grant", "decision": "revoked"}
	raw, err := json.Marshal(map[string]any{
		"schema": ingest.BehaviorGrantsSchema, "source_id": "grants", "scope": s.scope, "tenant_id": s.policy.TenantID,
		"region": s.policy.Region, "data_class": "synthetic", "batch_id": batch, "source_revision": "1", "mode": "full",
		"page": ingest.Page{Number: 1, Total: 1}, "started_at": redeliveryAt(140), "ended_at": end, "records": []any{row},
	})
	if err != nil {
		t.Fatal(err)
	}
	return Export{Source: "grants", Data: raw}
}

const redeliveryTask = "synthetic-0000"

// Only the final, redelivered export goes through the native input route.
// Its task already exists in the packed index and needs the verified tail.
func redeliveryFixture(t testing.TB, n int) (*Store, Export, Commit, time.Time) {
	t.Helper()
	s, last := visibilityStore(t, n-1)
	if _, err := s.BuildTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	end := last.Add(time.Minute)
	item := redeliveryGrant(t, s, redeliveryTask, "delivered", end)
	initial, err := s.Append(item.Source, item.Data, end)
	if err != nil || initial.Generation != uint64(n) || initial.Replayed || initial.Observations != 1 {
		t.Fatalf("initial receipt = %+v, %v", initial, err)
	}
	info, err := os.Stat(s.db.Path())
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() >= 100_000_000 {
		t.Fatal("fixture exceeded its size budget")
	}
	t.Logf("batches=%d db_bytes=%d", n, info.Size())
	return s, item, initial, end
}

func redeliveryPage(t testing.TB, s *Store, end time.Time) ([]byte, string) {
	t.Helper()
	var timing QueryTiming
	p, err := s.PageWithReuse(t.Context(), redeliveryTask, end, end, QueryOptions{Timing: &timing})
	if err != nil || timing.TailState == "" {
		t.Fatalf("page did not use the tail: %+v, %v", timing, err)
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return data, timing.TailState
}

func redeliveryTx(t testing.TB, s *Store) int {
	t.Helper()
	var id int
	if err := s.db.View(func(tx *bolt.Tx) error { id = tx.ID(); return nil }); err != nil {
		t.Fatal(err)
	}
	return id
}

// Keep this entire benchmark usable as a read-only overlay on the #226
// sources. Permit either transaction behavior here; the tests require zero.
func BenchmarkRefundRedelivery(b *testing.B) {
	for _, n := range []int{428, 3007} {
		for _, route := range []string{"append", "append-and-page"} {
			b.Run(fmt.Sprintf("%d/%s", n, route), func(b *testing.B) {
				s, item, expected, end := redeliveryFixture(b, n)
				expected.Replayed, expected.Observations = true, 0
				received := end.Add(time.Hour)
				want, _ := redeliveryPage(b, s, end)
				before := redeliveryTx(b, s)
				loads, reuses := 0, 0
				b.ReportAllocs()
				for b.Loop() {
					if got, err := s.Append(item.Source, item.Data, received); err != nil || got != expected {
						b.Fatalf("replay = %+v, %v", got, err)
					}
					if route == "append-and-page" {
						got, state := redeliveryPage(b, s, end)
						if !bytes.Equal(got, want) {
							b.Fatal("different first page after redelivery")
						}
						switch state {
						case "load":
							loads++
						case "reuse":
							reuses++
						default:
							b.Fatalf("unexpected tail state %q", state)
						}
					}
				}
				b.ReportMetric(float64(redeliveryTx(b, s)-before)/float64(b.N), "commits/op")
				if route == "append-and-page" {
					b.ReportMetric(float64(loads)/float64(b.N), "loads/op")
					b.ReportMetric(float64(reuses)/float64(b.N), "reuses/op")
				}
			})
		}
	}
}
