package stream

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestTaskTailSharesOnlyTheOriginalReadSnapshot(t *testing.T) {
	s := overlapStore(t)
	appendOverlap(t, s, 1, overlapFact("base", 1, `{"task_id":"A"}`))
	if _, err := s.BuildTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	appendOverlap(t, s, 4, overlapFact("late", 3, `{"task_id":"A","transaction_id":"t"}`))
	appendOverlap(t, s, 6, overlapFact("later", 2, `{"task_id":"A","authorization_id":"g"}`))
	at := time.Unix(6, 0).UTC()
	ctx := t.Context()
	read := func(cutoff, known time.Time, want int) (string, error) {
		var timing QueryTiming
		err := s.db.View(func(tx *bolt.Tx) error {
			v, err := s.visibleRuns(ctx, tx, tx.Bucket(metaBucket).Sequence(), known, &QueryOptions{Timing: &timing})
			if err != nil {
				return err
			}
			key := relation('t', "A")
			c := s.taskBlock(ctx, tx, key, false)
			c.reuse = true
			got := slices.Clone(v.batches)
			n, ok := c.selectBlock(ctx, tx, key, cutoff, v, got, &timing)
			if !ok || n != want || c.method != "tail" {
				return fmt.Errorf("want %d tail facts, got %d via %s", want, n, c.method)
			}
			return nil
		})
		return timing.TailState, err
	}
	const readers = 20
	var wg sync.WaitGroup
	states, errs := make([]string, readers), make([]error, readers)
	for i := range readers {
		wg.Go(func() { states[i], errs[i] = read(at, at, 3) })
	}
	wg.Wait()
	loads := 0
	for i, state := range states {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		switch state {
		case "load":
			loads++
		case "reuse":
		default:
			t.Fatalf("unexpected tail state %q", state)
		}
	}
	if loads != 1 {
		t.Fatalf("loaded the same tail %d times", loads)
	}
	check := func(event, known int64, count int, want string) {
		t.Helper()
		got, err := read(time.Unix(event, 0).UTC(), time.Unix(known, 0).UTC(), count)
		if err != nil || got != want {
			t.Fatalf("cutoffs %d/%d: %q %v", event, known, got, err)
		}
	}
	check(2, 6, 2, "reuse")
	check(1, 6, 1, "reuse")
	check(3, 4, 2, "load")
	check(3, 6, 3, "load")
	old := s.visible.Load()
	signal := SourceSignal{SourceID: "ledger", State: "gap", At: at, KnownAt: at, EvidenceRef: "gap"}
	for i := range 2 {
		if c, err := s.Mark(signal); err != nil || c.Replayed != (i == 1) {
			t.Fatalf("signal %+v: %v", c, err)
		}
		if i == 0 {
			check(3, 6, 3, "load")
		}
		check(3, 6, 3, "reuse")
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		if old.verifiedTail(ctx, tx, s.currentDelta(tx), nil) != nil {
			return fmt.Errorf("previous tail survived a commit")
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if s.visible.Load().verifiedTail(canceled, tx, s.currentDelta(tx), nil) != nil {
			return fmt.Errorf("ignored cancellation")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
