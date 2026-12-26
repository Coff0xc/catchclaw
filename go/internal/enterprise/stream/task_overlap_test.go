package stream

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// Build normalized test fixtures here to compare selected observations as
// multisets even when the higher-level evaluator would deduplicate events.
func overlapStore(t *testing.T) *Store {
	t.Helper()
	scope := ingest.Scope{Environment: "unit", Connector: "refund"}
	policy := ingest.Policy{Schema: ingest.PolicySchema, TenantID: "trusted", Region: "eu-demo",
		DataClass: "synthetic", Purpose: "risk_assessment", Sources: []ingest.Source{{ID: "ledger", Schema: ingest.BehaviorLedgerSchema, Scope: scope}}}
	s, err := Open(filepath.Join(t.TempDir(), "overlap.db"), policy, scope, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func overlapFact(id string, second int64, fields string) ingest.Observation {
	at := time.Unix(second, 0).UTC()
	return ingest.Observation{ID: id, ObservedAt: &at, Kind: ingest.BehaviorEffectKind, Facts: json.RawMessage(fields)}
}

func appendOverlap(t *testing.T, s *Store, second int64, rows ...ingest.Observation) {
	t.Helper()
	runID := fmt.Sprintf("%s%064x", evidence.HashPrefix, second)
	known := time.Unix(second, 0).UTC()
	run := ingest.SourceRun{Schema: ingest.SourceRunSchema, TenantID: s.policy.TenantID, Region: s.policy.Region, Scope: s.scope,
		RunID: runID, EndedAt: &known, SourceID: "ledger", Format: ingest.BehaviorLedgerSchema, Purpose: s.policy.Purpose, DataClass: s.policy.DataClass}
	batch := ingest.Batch{Run: run, Observations: rows}
	for i := range rows {
		rows[i].SourceRunID = runID
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		d := pendingDelta(tx)
		if _, err := persistRun(tx, batch, d); err != nil {
			return err
		}
		return d.publish(tx)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTaskOverlapTraversesAliasesWithoutDroppingDuplicates(t *testing.T) {
	s := overlapStore(t)
	first := overlapFact("a", 1, `{"task_id":"A","transaction_id":"old"}`)
	appendOverlap(t, s, 10,
		first, first,
		overlapFact("b", 1, `{"task_id":"B","attempt_id":"attempt"}`),
		overlapFact("c", 1, `{"task_id":"C","correlation_id":"correlation"}`),
		overlapFact("d", 1, `{"task_id":"D","authorization_id":"approval"}`),
		overlapFact("e", 1, `{"task_id":"E"}`),
		overlapFact("isolated", 1, `{"task_id":"isolated"}`),
		overlapFact("future", 8, `{"parent_task_id":"D","task_id":"E"}`),
		overlapFact("orphan", 2, `{"attempt_id":"unbound","operation_id":"operation"}`))
	if _, err := s.BuildTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	// These runs deliberately arrive out of order. The new grants, an
	// unbound operation and the conflicting reuse of an old observation ID
	// join previously separate components through different kinds of edges.
	appendOverlap(t, s, 23,
		overlapFact("a", 4, `{"authorization_id":"approval"}`),
		overlapFact("new", 5, `{"operation_id":"operation","correlation_id":"correlation"}`))
	appendOverlap(t, s, 21,
		overlapFact("reversal", 2, `{"reversal_of":"old","attempt_id":"attempt"}`),
		overlapFact("link", 3, `{"task_id":"B","attempt_id":"unbound"}`))
	appendOverlap(t, s, 22,
		overlapFact("approval-edge", 7, `{"task_id":"E","authorization_id":"approval"}`))
	ctx := t.Context()
	err := s.db.View(func(tx *bolt.Tx) error {
		for _, cut := range []int64{10, 21, 22, 23} {
			known := time.Unix(cut, 0).UTC()
			visible, err := s.visibleRuns(ctx, tx, tx.Bucket(metaBucket).Sequence(), known, nil)
			if err != nil {
				return err
			}
			for second := int64(1); second <= 8; second++ {
				at := time.Unix(second, 0).UTC()
				for _, task := range []string{"A", "B", "C", "D", "E", "isolated"} {
					key := relation('t', task)
					candidate := s.taskBlock(ctx, tx, key, true)
					want, got := slices.Clone(visible.batches), slices.Clone(visible.batches)
					expected, err := loadTask(ctx, tx, want, visible.positions, task, at)
					if err != nil {
						return err
					}
					count, ok := candidate.selectBlock(ctx, tx, key, at, visible, got, nil)
					if !ok || expected != count || (task == "isolated") != (candidate.method == "segment") {
						t.Fatalf("task %s at %d/%d wanted %d got %d via %s", task, second, cut, expected, count, candidate.method)
					}
					for i := range want {
						if !slices.Equal(overlapRows(t, want[i]), overlapRows(t, got[i])) {
							t.Fatalf("task %s at %d/%d changed facts in batch %d", task, second, cut, i)
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func overlapRows(t *testing.T, batch ingest.Batch) []string {
	t.Helper()
	var values []string
	for _, row := range batch.Observations {
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, string(raw))
	}
	slices.Sort(values)
	return values
}

func TestTaskOverlapRejectsIncompleteOrOversizedReads(t *testing.T) {
	for _, mode := range []string{"changed", "budget", "missing"} {
		t.Run(mode, func(t *testing.T) {
			s := overlapStore(t)
			row := overlapFact("a", 1, `{"task_id":"A"}`)
			appendOverlap(t, s, 10, row)
			if _, err := s.BuildTaskIndex(t.Context()); err != nil {
				t.Fatal(err)
			}
			late := overlapFact("new", 2, `{"task_id":"A"}`)
			if mode == "budget" {
				late.Revision = string(bytes.Repeat([]byte("x"), maxBlockBytes))
			}
			appendOverlap(t, s, 20, late)
			if mode != "budget" {
				if err := s.db.Update(func(tx *bolt.Tx) error {
					facts := tx.Bucket(factBucket)
					key, raw := facts.Cursor().First()
					if mode == "missing" {
						return facts.Delete(bytes.Clone(key))
					}
					altered := bytes.Replace(raw, []byte(`"observation_id":"a"`), []byte(`"observation_id":"changed"`), 1)
					return facts.Put(bytes.Clone(key), altered)
				}); err != nil {
					t.Fatal(err)
				}
			}
			ctx := t.Context()
			if err := s.db.View(func(tx *bolt.Tx) error {
				at := time.Unix(30, 0).UTC()
				visible, err := s.visibleRuns(ctx, tx, tx.Bucket(metaBucket).Sequence(), at, nil)
				if err != nil {
					return err
				}
				got := slices.Clone(visible.batches)
				key := relation('t', "A")
				candidate := s.taskBlock(ctx, tx, key, false)
				if n, ok := candidate.selectBlock(ctx, tx, key, at, visible, got, nil); ok || n != 0 {
					t.Fatal("accepted an incomplete continuation")
				}
				for _, batch := range got {
					if len(batch.Observations) != 0 {
						t.Fatal("partial candidates leaked into fallback")
					}
				}
				n, err := loadTask(ctx, tx, got, visible.positions, "A", at)
				if mode == "missing" && err == nil {
					t.Fatal("missing authoritative fact was accepted")
				}
				if mode != "missing" && (err != nil || n != 2) {
					t.Fatalf("fallback was truncated: %d %v", n, err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTaskRunSummaryIsOptionalAndTransactionBound(t *testing.T) {
	for _, mode := range []string{"unknown write", "missing", "damaged", "many runs", "external binding"} {
		t.Run(mode, func(t *testing.T) {
			s := overlapStore(t)
			appendOverlap(t, s, 1, overlapFact("a", 1, `{"task_id":"A"}`), overlapFact("b", 1, `{"task_id":"B","transaction_id":"other"}`))
			if _, err := s.BuildTaskIndex(t.Context()); err != nil {
				t.Fatal(err)
			}
			appendOverlap(t, s, 2, overlapFact("late", 1, `{"task_id":"A","transaction_id":"fresh"}`))
			read := func(method string, want int) {
				t.Helper()
				if err := s.db.View(func(tx *bolt.Tx) error {
					at := time.Unix(200, 0).UTC()
					visible, err := s.visibleRuns(t.Context(), tx, tx.Bucket(metaBucket).Sequence(), at, nil)
					if err != nil {
						return err
					}
					key := relation('t', "A")
					candidate := s.taskBlock(t.Context(), tx, key, false)
					batches := slices.Clone(visible.batches)
					count, ok := candidate.selectBlock(t.Context(), tx, key, at, visible, batches, nil)
					if !ok || count != want || candidate.method != method {
						t.Fatalf("wanted %s with %d facts got %s with %d", method, want, candidate.method, count)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			read("tail", 2)
			want := 2
			switch mode {
			case "many runs":
				for i := range maxTailRuns {
					appendOverlap(t, s, int64(i)+3, overlapFact("duplicate", 1, `{"task_id":"A"}`))
				}
				want += maxTailRuns
			case "external binding":
				appendOverlap(t, s, 3, overlapFact("external", 1, `{"reversal_of":"other","transaction_id":"fresh"}`))
				want += 2
			default:
				if err := s.db.Update(func(tx *bolt.Tx) error {
					meta := tx.Bucket(metaBucket)
					switch mode {
					case "missing":
						return meta.Delete(taskTailKey)
					case "damaged":
						raw := bytes.Clone(meta.Get(taskTailKey))
						// Even a matching transaction must verify the summary.
						binary.BigEndian.PutUint64(raw, uint64(tx.ID()))
						raw[len(raw)-1] ^= 1
						return meta.Put(taskTailKey, raw)
					default:
						return meta.Put([]byte("untracked"), []byte("change"))
					}
				}); err != nil {
					t.Fatal(err)
				}
			}
			read("delta", want)
		})
	}
}
