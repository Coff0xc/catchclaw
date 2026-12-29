package stream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

// The independent sequential reader is also used by checkpoint coverage.
// Check the complete header sequence and position map, not just the count.
func visibilityAt(t *testing.T, s *Store, at time.Time) *runSnapshot {
	t.Helper()
	ctx := t.Context()
	var result *runSnapshot
	if err := s.db.View(func(tx *bolt.Tx) error {
		generation := tx.Bucket(metaBucket).Sequence()
		want, err := s.readVisibleRuns(ctx, tx, generation, sortableTime(at))
		if err != nil {
			return err
		}
		got, err := s.visibleRuns(ctx, tx, generation, at, nil)
		if err != nil {
			return err
		}
		if got.transaction != tx.ID() || got.generation != generation || got.cutoff != want.cutoff ||
			got.nextClock != want.nextClock || !reflect.DeepEqual(got.batches, want.batches) || !maps.Equal(got.positions, want.positions) {
			return fmt.Errorf("visible source order or identity differs at %s", at)
		}
		result = got
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestRefundVisibilityClockWindows(t *testing.T) {
	for _, n := range []int{0, 4, 428, 3007} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s, last := visibilityStore(t, n)
			first := time.Unix(100, 0).UTC()
			if v := visibilityAt(t, s, first.Add(-1)); len(v.batches) != 0 {
				t.Fatal("future sources became visible")
			}
			visibilityAt(t, s, first.Add(-time.Second))
			if n == 0 {
				visibilityAt(t, s, last.Add(time.Second))
				return
			}
			for _, at := range []time.Time{first, last, last.Add(-time.Second), first, last} {
				v := visibilityAt(t, s, at)
				if visibilityAt(t, s, at) != v {
					t.Fatal("exact cutoff missed")
				}
				w := visibilityAt(t, s, at.Add(time.Second-1))
				if w == v || len(v.batches) > 0 && &w.batches[0] != &v.batches[0] {
					t.Fatal("expected the same headers and distinct cutoff state")
				}
				visibilityAt(t, s, at.Add(time.Second))
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			if err := s.db.View(func(tx *bolt.Tx) error {
				_, err := s.visibleRuns(canceled, tx, tx.Bucket(metaBucket).Sequence(), last.Add(1), nil)
				return err
			}); !errors.Is(err, context.Canceled) {
				t.Fatal("canceled hit returned a directory", err)
			}
		})
	}
}

func TestRefundVisibilityLateOldTransaction(t *testing.T) {
	s, at := visibilityStore(t, 428)
	old, err := s.db.Begin(false)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Rollback()
	generation := old.Bucket(metaBucket).Sequence()
	want, err := s.readVisibleRuns(t.Context(), old, generation, sortableTime(at))
	if err != nil {
		t.Fatal(err)
	}
	// Commit maintenance at the same generation while the earlier read
	// transaction still holds its original pages. A newly started reader
	// will first validate the directory against the newer transaction.
	if err := s.db.Update(func(tx *bolt.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	latest := visibilityAt(t, s, at)
	if latest.transaction <= old.ID() || latest.generation != generation {
		t.Fatal("expected a later committed transaction at the same generation")
	}
	// An older reader must still complete its own checked read, even though
	// the latest directory has been published in the meantime.
	got, err := s.visibleRuns(t.Context(), old, generation, at, nil)
	if err != nil || got == nil || got.transaction != old.ID() ||
		!reflect.DeepEqual(got.batches, want.batches) || !maps.Equal(got.positions, want.positions) {
		t.Fatalf("old transaction changed its evidence: %v", err)
	}
	if visibilityAt(t, s, at) != latest {
		t.Fatal("old reader evicted the checked current directory")
	}
}

func TestRefundVisibilityInvalidatedHeaders(t *testing.T) {
	// Dense enough for key ordering. Each change commits a new transaction
	// while keeping the same generation, including a future source change.
	s, last := visibilityStore(t, 1032)
	original := visibilityAt(t, s, last)
	var firstID, lastID, firstRaw, lastRaw []byte
	if err := s.db.View(func(tx *bolt.Tx) error {
		clock := tx.Bucket(timeBucket).Cursor()
		first, _ := clock.First()
		firstID = bytes.Clone(first[12:])
		final, _ := clock.Last()
		lastID = bytes.Clone(final[12:])
		runs := tx.Bucket(runsBucket)
		firstRaw, lastRaw = bytes.Clone(runs.Get(firstID)), bytes.Clone(runs.Get(lastID))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"foreign", "wrong-clock", "missing", "duplicate", "several", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			if err := s.db.Update(func(tx *bolt.Tx) error {
				runs, clock := tx.Bucket(runsBucket), tx.Bucket(timeBucket)
				if err := runs.Put(firstID, firstRaw); err != nil {
					return err
				}
				if err := runs.Put(lastID, lastRaw); err != nil {
					return err
				}
				duplicate := sortableTime(last.Add(2))
				stale := append(duplicate[:], firstID...)
				invalid := []byte{255}
				for _, k := range [][]byte{stale, invalid} {
					if err := clock.Delete(k); err != nil {
						return err
					}
				}
				var changed ingest.SourceRun
				if err := json.Unmarshal(lastRaw, &changed); err != nil {
					return err
				}
				switch mode {
				case "foreign":
					changed.TenantID = "other"
				case "wrong-clock":
					later := last.Add(time.Hour)
					changed.EndedAt = &later
				case "missing":
					return runs.Delete(lastID)
				case "duplicate":
					return clock.Put(stale, nil)
				case "several":
					if err := runs.Put(firstID, []byte("{")); err != nil {
						return err
					}
					changed.Scope.Connector = "other"
					if err := clock.Put(invalid, nil); err != nil {
						return err
					}
				case "malformed":
					return clock.Put(invalid, nil)
				}
				return putJSON(runs, lastID, changed)
			}); err != nil {
				t.Fatal(err)
			}
			if mode != "several" {
				early := visibilityAt(t, s, last.Add(-1))
				if early.transaction == original.transaction || early.generation != original.generation {
					t.Fatal("expected maintenance at the same generation")
				}
			}
			if mode == "duplicate" {
				visibilityAt(t, s, last.Add(1))
			}
			if err := s.db.View(func(tx *bolt.Tx) error {
				at := last.Add(2)
				before := s.visible.Load()
				_, want := s.readVisibleRuns(t.Context(), tx, original.generation, sortableTime(at))
				got, err := s.visibleRuns(t.Context(), tx, original.generation, at, nil)
				if got != nil || err == nil || want == nil || err.Error() != want.Error() || reflect.TypeOf(err) != reflect.TypeOf(want) || s.visible.Load() != before {
					return fmt.Errorf("unexpected directory or different first error: %v / %v", err, want)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Exercise a real task on either side of the dense-read threshold. Compare
// every complete report, including coverage for all other visible tasks.
func TestRefundVisibilityLargePrefixReplay(t *testing.T) {
	for _, n := range []int{428, 3007} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s, last := visibilityStore(t, n)
			ctx := t.Context()
			at := time.Unix(100, 0).UTC()
			for _, known := range []time.Time{at, last.Add(-time.Second), last, last.Add(1), last.Add(-1), at} {
				v := visibilityAt(t, s, known)
				got, err := s.Query(ctx, "synthetic-0000", at, known, true)
				if err != nil {
					t.Fatal(err)
				}
				event, err := s.QueryWithOptions(ctx, "synthetic-0000", at, known, QueryOptions{EventOnly: true, CompareFull: true})
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, event) || !got.ComparedFullReplay || got.SelectedFacts != 1 || len(v.batches) == 0 {
					t.Fatal("dynamic, event or replay evidence mismatch", known)
				}
			}
		})
	}
}

// Check both sides of the experimental dense-prefix threshold against the
// chronological reader at the generation used by the million-observation fixture.
func TestRefundVisibilityDenseBoundary(t *testing.T) {
	s, last := visibilityStore(t, 428)
	for _, count := range []int{252, 256, 428, 252} {
		s.visible.Store(nil)
		at := time.Unix(100+int64((count-1)/4), 0).UTC()
		if v := visibilityAt(t, s, at); len(v.batches) != count {
			t.Fatalf("visible count %d at %s, expected %d", len(v.batches), at, count)
		}
	}
	before := visibilityAt(t, s, last)
	// Corrupt two original headers without advancing the evidence generation.
	// The sorted reader must still report the same first chronological error.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		clock := tx.Bucket(timeBucket).Cursor()
		first, _ := clock.First()
		final, _ := clock.Last()
		runs := tx.Bucket(runsBucket)
		if err := runs.Put(first[12:], []byte("{")); err != nil {
			return err
		}
		return runs.Delete(final[12:])
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		_, want := s.readVisibleRuns(t.Context(), tx, before.generation, sortableTime(last))
		got, err := s.visibleRuns(t.Context(), tx, before.generation, last, nil)
		if got != nil || err == nil || want == nil || err.Error() != want.Error() ||
			reflect.TypeOf(err) != reflect.TypeOf(want) || s.visible.Load() != before {
			return fmt.Errorf("unexpected directory or distinct first error: %v / %v", err, want)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
