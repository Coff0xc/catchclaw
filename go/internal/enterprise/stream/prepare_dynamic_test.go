package stream

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestPrepareDynamicIsScopedAndOptional(t *testing.T) {
	s := overlapStore(t)
	at := func(i int64) time.Time { return time.Unix(i, 0).UTC() }
	ctx := t.Context()
	get := func(event, known int64, want string, runs, rows int) {
		t.Helper()
		p, err := s.PrepareDynamic(ctx, at(event), at(known))
		if err != nil || p.Ready != (want != "unavailable") || p.TailState != want || p.Runs != runs ||
			p.TailRows != rows || p.ConfigurationFacts != 0 || p.ActiveGaps != 0 {
			t.Fatalf("preparation at %d/%d = %+v %v", event, known, p, err)
		}
	}
	appendOverlap(t, s, 1, overlapFact("base", 1, `{"task_id":"A"}`))
	get(1, 1, "unavailable", 1, 0)
	if _, err := s.BuildTaskIndex(ctx); err != nil {
		t.Fatal(err)
	}
	get(1, 1, "empty", 1, 0)
	appendOverlap(t, s, 6, overlapFact("later", 2, `{"task_id":"A","transaction_id":"t"}`))
	appendOverlap(t, s, 4, overlapFact("early", 3, `{"task_id":"A","authorization_id":"g"}`))
	get(2, 4, "load", 2, 1)
	get(3, 4, "reuse", 2, 1)
	get(2, 6, "load", 3, 2)
	get(6, 6, "reuse", 3, 2)
	get(3, 4, "load", 2, 1)
	state := s.visible.Load()
	for _, batch := range state.batches {
		if len(batch.Observations) != 0 {
			t.Fatal("prepared rows leaked into the shared directory")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if p, err := s.PrepareDynamic(canceled, at(6), at(6)); !errors.Is(err, context.Canceled) || p.Ready {
		t.Fatal(p, err)
	}
	if p, err := s.PrepareDynamic(ctx, time.Time{}, time.Time{}); err == nil || p.Ready {
		t.Fatal("missing cutoff", p, err)
	}

	// A legacy writer leaves no trusted tail directory. The original
	// boundary walk remains available and must recover the same rows.
	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(metaBucket).Delete(taskTailKey) }); err != nil {
		t.Fatal(err)
	}
	get(6, 6, "unavailable", 3, 0)
	if err := s.db.View(func(tx *bolt.Tx) error {
		v, err := s.visibleRuns(ctx, tx, tx.Bucket(metaBucket).Sequence(), at(6), nil)
		if err != nil {
			return err
		}
		got, want := slices.Clone(v.batches), slices.Clone(v.batches)
		key := relation('t', "A")
		c := s.taskBlock(ctx, tx, key, false)
		c.reuse = true
		count, ok := c.selectBlock(ctx, tx, key, at(6), v, got, nil)
		full, err := loadTask(ctx, tx, want, v.positions, "A", at(6))
		if err != nil || !ok || c.method != "delta" || count != full || full != 3 {
			return fmt.Errorf("fallback %s: %d/%d %v", c.method, count, full, err)
		}
		for i := range want {
			if !slices.Equal(overlapRows(t, want[i]), overlapRows(t, got[i])) {
				return fmt.Errorf("fallback returned different observations")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareDynamicIsIndependentOfTaskPages(t *testing.T) {
	ctx := t.Context()
	at := time.Unix(2, 0).UTC()
	for _, tc := range []struct {
		name    string
		bucket  []byte
		failure bool
	}{
		{"task payload", taskBlocks, false}, {"source directory", timeBucket, true}, {"coverage", gapBucket, true}, {"policy", metaBucket, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := overlapStore(t)
			appendOverlap(t, s, 1, overlapFact("base", 1, `{"task_id":"A"}`))
			if _, err := s.BuildTaskIndex(ctx); err != nil {
				t.Fatal(err)
			}
			if err := s.db.Update(func(tx *bolt.Tx) error {
				b := tx.Bucket(tc.bucket)
				key := []byte("invalid")
				if tc.name == "policy" {
					key = policyKey
				}
				if tc.name == "task payload" {
					key, _ = b.Cursor().First()
				}
				return b.Put(key, []byte("invalid"))
			}); err != nil {
				t.Fatal(err)
			}
			p, err := s.PrepareDynamic(ctx, at, time.Time{})
			if (err != nil) != tc.failure || p.Ready == tc.failure {
				t.Fatal(p, err)
			}
			if s.checkpoint != nil || s.preloaded.Load() != nil {
				t.Fatal("preparation accessed a checkpoint or preloaded task payloads")
			}
		})
	}
}

func TestPrepareDynamicCoalescesAndBoundsTheTail(t *testing.T) {
	s := overlapStore(t)
	ctx := t.Context()
	at := time.Unix(100, 0).UTC()
	appendOverlap(t, s, 1, overlapFact("base", 1, `{"task_id":"A"}`))
	if _, err := s.BuildTaskIndex(ctx); err != nil {
		t.Fatal(err)
	}
	appendOverlap(t, s, 2, overlapFact("change", 2, `{"task_id":"A"}`))
	var wg sync.WaitGroup
	var state [20]DynamicPreparation
	var errs [20]error
	for i := range state {
		wg.Go(func() { state[i], errs[i] = s.PrepareDynamic(ctx, at, at) })
	}
	wg.Wait()
	loads := 0
	for i, p := range state {
		if errs[i] != nil || !p.Ready || p.TailRows != 1 || (p.TailState != "load" && p.TailState != "reuse") {
			t.Fatal(p, errs[i])
		}
		if p.TailState == "load" {
			loads++
		}
	}
	if loads != 1 {
		t.Fatal("multiple initial scans", loads)
	}
	for i := int64(3); i <= maxTailRuns+2; i++ {
		appendOverlap(t, s, i, overlapFact(fmt.Sprintf("change-%d", i), 2, `{"task_id":"A"}`))
	}
	if p, err := s.PrepareDynamic(ctx, at, at); err != nil || p.Ready || p.TailState != "unavailable" {
		t.Fatal("unbounded tail", p, err)
	}
}
