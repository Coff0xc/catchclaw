package stream

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"reflect"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func sourceLayoutWitness(t *testing.T, s *Store) (sourceHeaderProof, int) {
	t.Helper()
	var proof sourceHeaderProof
	var token int
	if err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		proof, err = proveSourceHeaders(t.Context(), tx)
		token = tx.ID()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return proof, token
}

func sourceOrderWitness(t *testing.T, s *Store, known time.Time) (int, QueryTiming) {
	t.Helper()
	var count int
	var timing QueryTiming
	if err := s.db.View(func(tx *bolt.Tx) error {
		generation := tx.Bucket(metaBucket).Sequence()
		cutoff := sortableTime(known)
		want, err := s.readVisibleRuns(t.Context(), tx, generation, cutoff)
		if err != nil {
			return err
		}
		start := time.Now()
		got, err := s.readDynamicRuns(t.Context(), tx, generation, cutoff, &timing, false)
		timing.SourceRead = time.Since(start)
		if err != nil {
			return err
		}
		if got.generation != want.generation || got.transaction != want.transaction ||
			got.cutoff != want.cutoff || got.nextClock != want.nextClock ||
			!reflect.DeepEqual(got.batches, want.batches) || !maps.Equal(got.positions, want.positions) {
			t.Fatal("ordered traversal changed original clock order or visible headers")
		}
		count = len(want.batches)
		checkSourcePhaseBounds(t, timing)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return count, timing
}

func checkSourcePhaseBounds(t *testing.T, timing QueryTiming) {
	t.Helper()
	clock, lookup, decode := timing.SourceClockPrefix, timing.SourceHeaderLookup, timing.SourceHeaderDecode
	total := clock + lookup + decode
	if clock < 0 || lookup < 0 || decode < 0 || total > timing.SourceRead ||
		timing.SourceHeaderOrder == "" && total != 0 {
		t.Fatal("source phases overlap or escape the enclosing read", timing)
	}
}

func prepareSourceLayoutPacks(t *testing.T, s *Store) {
	t.Helper()
	ctx := t.Context()
	if _, err := s.RepackTaskDirectory(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RepackTaskTail(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RepackTaskBase(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSourceHeaderLayoutPreservesPackedReaders(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
	prepareSourceLayoutPacks(t, s)
	original := originalTailEvidence(t, s)
	before, token := sourceLayoutWitness(t, s)
	directory, _ := directoryState(t, s)
	count, timing := sourceOrderWitness(t, s, known)
	if count != before.Rows[0] || timing.SourceHeaderOrder != "targeted" || timing.SourceHeaderSeeks != count || timing.SourceHeaderNext != 0 {
		t.Fatalf("ordinary original reader changed: count=%d timing=%+v", count, timing)
	}
	if err := checkPackedTailPage(ctx, s, at, known, true); err != nil {
		t.Fatal(err)
	}
	report, err := s.RepackSourceHeaders(ctx)
	if err != nil || report.Schema != "catchclaw.refund-source-header-layout/v1" ||
		report.Runs != count || report.Clocks != count || report.Bytes != before.Bytes ||
		report.Generation != directory.Generation || report.Base != directory.Base ||
		!report.PreservedCompact || !report.PreservedTail || !report.PreservedBase {
		t.Fatal("source layout maintenance failed", report, err)
	}
	if after, id := sourceLayoutWitness(t, s); after != before || id != token+1 {
		t.Fatal("source layout changed original source trees")
	}
	if after, _ := directoryState(t, s); after != directory || originalTailEvidence(t, s) != original {
		t.Fatal("source maintenance changed original evidence or references")
	}
	_, timing = sourceOrderWitness(t, s, known)
	if timing.SourceHeaderOrder != "prepared_dense" || timing.SourceHeaderSeeks != 1 || timing.SourceHeaderNext != count-1 {
		t.Fatalf("prepared dense path did not traverse contiguous source keys: %+v", timing)
	}
	t.Logf("original source rows=%d clock rows=%d content bytes=%d ordered digest=%s; logical seeks %d -> %d and %d next",
		report.Runs, report.Clocks, report.Bytes, report.Digest, count, timing.SourceHeaderSeeks, timing.SourceHeaderNext)
	s.visible.Store(nil)
	var pageTiming QueryTiming
	if _, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{CompareFull: true, Timing: &pageTiming}); err != nil ||
		pageTiming.SourceHeaderOrder != "prepared_dense" || pageTiming.TaskCompactState == "" ||
		pageTiming.TaskBasePackState != "read" || pageTiming.TailPackState != "read" || pageTiming.TailState != "" {
		t.Fatalf("ordinary query lost a prepared layout: %+v %v", pageTiming, err)
	}
	checkSourcePhaseBounds(t, pageTiming)
	if _, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{Timing: &pageTiming}); err != nil ||
		pageTiming.SourceHeaderOrder != "" || pageTiming.SourceHeaderSeeks != 0 || pageTiming.SourceHeaderNext != 0 {
		t.Fatal("cached source read reported a new traversal", pageTiming, err)
	}
	checkSourcePhaseBounds(t, pageTiming)
	for _, cutoff := range []int64{100, 200, 210, 230, 239, 240} {
		visibilityAt(t, s, time.Unix(cutoff, 0).UTC())
	}
	var readers sync.WaitGroup
	var failures [4]error
	for i := range failures {
		readers.Go(func() { failures[i] = checkPackedTailPage(ctx, s, at, known, true) })
	}
	readers.Wait()
	for _, err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.RepackSourceHeaders(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled source maintenance succeeded", err)
	}
	if after, id := sourceLayoutWitness(t, s); after != before || id != token+1 {
		t.Fatal("canceled source maintenance committed")
	}
	path, policy, scope := s.db.Path(), s.policy, s.scope
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := Open(path, policy, scope, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.RepackSourceHeaders(ctx); err == nil {
		t.Fatal("read-only source maintenance succeeded")
	}
	if err := checkPackedTailPage(ctx, reader, at, known, true); err != nil {
		t.Fatal(err)
	}
	if _, timing := sourceOrderWitness(t, reader, known); timing.SourceHeaderOrder != "prepared_dense" {
		t.Fatal("source marker did not survive read-only reopen", timing)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, policy, scope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	prior := SourceSignal{SourceID: "ledger", State: "gap", At: time.Unix(175, 0).UTC(), KnownAt: time.Unix(210, 0).UTC(), EvidenceRef: "missing"}
	if got, err := s.Mark(prior); err != nil || !got.Replayed {
		t.Fatal("exact replay changed source maintenance state", got, err)
	}
	if _, timing := sourceOrderWitness(t, s, known); timing.SourceHeaderOrder != "prepared_dense" {
		t.Fatal("exact replay invalidated source layout")
	}
	newSignal := SourceSignal{SourceID: "ledger", State: "gap", At: time.Unix(180, 0).UTC(), KnownAt: time.Unix(250, 0).UTC(), EvidenceRef: "later"}
	if _, err := s.Mark(newSignal); err != nil {
		t.Fatal(err)
	}
	if _, timing := sourceOrderWitness(t, s, known); timing.SourceHeaderOrder != "targeted" {
		t.Fatal("new generation retained stale source marker")
	}
	var afterWrite QueryTiming
	if _, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{CompareFull: true, Timing: &afterWrite}); err != nil ||
		afterWrite.TaskCompactState == "" || afterWrite.TaskBasePackState != "" || afterWrite.TailPackState != "" {
		t.Fatal("new generation revived stale physical layout", afterWrite, err)
	}
	repacked, err := s.RepackSourceHeaders(ctx)
	if err != nil || !repacked.PreservedCompact || repacked.PreservedTail || repacked.PreservedBase {
		t.Fatal("source maintenance revived stale layouts", repacked, err)
	}
	if _, timing := sourceOrderWitness(t, s, known); timing.SourceHeaderOrder != "prepared_dense" {
		t.Fatal("new source preparation did not select verified dense traversal")
	}
}

func TestSourceHeaderLayoutDenseAndSparseClockWitness(t *testing.T) {
	s, last := visibilityStore(t, 428)
	ctx := t.Context()
	if _, err := s.BuildTaskIndex(ctx); err != nil {
		t.Fatal(err)
	}
	before, token := sourceLayoutWitness(t, s)
	count, timing := sourceOrderWitness(t, s, last)
	if count != 428 || timing.SourceHeaderOrder != "targeted" || timing.SourceHeaderSeeks != 428 {
		t.Fatal("unprepared source order changed", count, timing)
	}
	t.Logf("targeted source miss: clock=%s lookup=%s decode=%s total=%s", timing.SourceClockPrefix, timing.SourceHeaderLookup, timing.SourceHeaderDecode, timing.SourceRead)
	if timing.SourceClockPrefix+timing.SourceHeaderLookup+timing.SourceHeaderDecode == 0 {
		t.Fatal("targeted 428-header traversal recorded no source phase interval")
	}
	report, err := s.RepackSourceHeaders(ctx)
	if err != nil || report.Runs != 428 || report.Clocks != 428 || report.PreservedCompact || report.PreservedTail || report.PreservedBase {
		t.Fatal("old index source maintenance failed", report, err)
	}
	if after, id := sourceLayoutWitness(t, s); after != before || id != token+1 {
		t.Fatal("source trees changed")
	}
	count, timing = sourceOrderWitness(t, s, last)
	if count != 428 || timing.SourceHeaderOrder != "prepared_dense" || timing.SourceHeaderSeeks != 1 || timing.SourceHeaderNext != 427 {
		t.Fatal("prepared full prefix changed", count, timing)
	}
	t.Logf("prepared dense source miss: clock=%s lookup=%s decode=%s total=%s", timing.SourceClockPrefix, timing.SourceHeaderLookup, timing.SourceHeaderDecode, timing.SourceRead)
	if timing.SourceClockPrefix+timing.SourceHeaderLookup+timing.SourceHeaderDecode == 0 {
		t.Fatal("dense 428-header traversal recorded no source phase interval")
	}
	early := time.Unix(100, 0).UTC()
	count, timing = sourceOrderWitness(t, s, early)
	if count != 4 || timing.SourceHeaderOrder != "targeted" || timing.SourceHeaderSeeks != 4 || timing.SourceHeaderNext != 0 {
		t.Fatal("sparse source query changed", count, timing)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(metaBucket).Put(sourceHeaderLayoutKey, []byte("damaged"))
	}); err != nil {
		t.Fatal(err)
	}
	if _, timing := sourceOrderWitness(t, s, last); timing.SourceHeaderOrder != "targeted" {
		t.Fatal("invalid marker changed strategy")
	}
}

func TestSourceHeaderLayoutRejectsInvalidOriginalAndKeepsErrorOrder(t *testing.T) {
	for _, malformedClock := range []bool{false, true} {
		s, last := visibilityStore(t, 428)
		ctx := t.Context()
		if _, err := s.BuildTaskIndex(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RepackSourceHeaders(ctx); err != nil {
			t.Fatal(err)
		}
		proof, _ := sourceLayoutWitness(t, s)
		// A current, well-framed marker cannot authenticate damaged original
		// headers. In this owned synthetic fixture the clock order must
		// still determine which original error is reported first.
		if err := s.db.Update(func(tx *bolt.Tx) error {
			clock := tx.Bucket(timeBucket)
			first, _ := clock.Cursor().First()
			if err := tx.Bucket(runsBucket).Put(bytes.Clone(first[12:]), []byte("{")); err != nil {
				return err
			}
			if malformedClock {
				if err := clock.Put([]byte{255}, nil); err != nil {
					return err
				}
			}
			return tx.Bucket(metaBucket).Put(sourceHeaderLayoutKey,
				encodeSourceHeaderMarker(tx.ID(), tx.Bucket(metaBucket).Sequence(), proof))
		}); err != nil {
			t.Fatal(err)
		}
		var token int
		if err := s.db.View(func(tx *bolt.Tx) error {
			token = tx.ID()
			generation := tx.Bucket(metaBucket).Sequence()
			cutoff := sortableTime(last.Add(time.Hour))
			want, wantErr := s.readVisibleRuns(ctx, tx, generation, cutoff)
			var timing QueryTiming
			got, gotErr := s.readDynamicRuns(ctx, tx, generation, cutoff, &timing, false)
			if want != nil || got != nil || gotErr == nil || wantErr == nil || gotErr.Error() != wantErr.Error() {
				t.Fatal("marker hid or reordered original header error", gotErr, wantErr)
			}
			if !malformedClock && timing.SourceHeaderOrder != "prepared_dense" {
				t.Fatal("fixture did not exercise the hinted dense path")
			}
			if malformedClock && (timing.SourceHeaderOrder != "" || timing.SourceClockPrefix != 0 ||
				timing.SourceHeaderLookup != 0 || timing.SourceHeaderDecode != 0) {
				t.Fatal("original chronological fallback emitted bounded source telemetry", timing)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RepackSourceHeaders(ctx); err == nil {
			t.Fatal("source maintenance accepted an invalid original")
		}
		if err := s.db.View(func(tx *bolt.Tx) error {
			if tx.ID() != token {
				t.Fatal("rejected original maintenance committed")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSourceHeaderLayoutRejectsDamagedOptionalLayouts(t *testing.T) {
	for _, mode := range []string{"compact", "tail", "base", "seal", "future-seal"} {
		t.Run(mode, func(t *testing.T) {
			s := visibilityRefund(t)
			ctx := t.Context()
			prepareSourceLayoutPacks(t, s)
			original := originalTailEvidence(t, s)
			if err := s.updateFeed(func(tx *bolt.Tx, d *taskDelta) (bool, error) {
				switch mode {
				case "compact":
					raw := bytes.Clone(tx.Bucket(compactTaskBucket).Get(compactTaskData))
					raw[len(raw)-1] ^= 1
					return true, writeCompactReferences(ctx, tx, d.base, d.through, raw)
				case "tail":
					raw := bytes.Clone(tx.Bucket(packedTailBucket).Get(packedTailData))
					raw[len(raw)-1] ^= 1
					return true, writePackedTail(ctx, tx, d, raw)
				case "base":
					b := tx.Bucket(packedBaseBucket)
					index, data := bytes.Clone(b.Get(packedBaseDirectory)), bytes.Clone(b.Get(packedBaseData))
					data[0] ^= 1
					return true, writePackedBase(ctx, tx, d, index, data)
				case "seal":
					return true, tx.Bucket(metaBucket).Put(compactDirectorySealKey, []byte("damaged"))
				default:
					b := tx.Bucket(compactTaskBucket)
					seal, ok := readCompactDirectorySeal(tx, b, tx.ID()-1, d.base, d.through)
					if !ok {
						return false, errors.New("missing current compact seal")
					}
					seal.transaction = tx.ID() + 1
					return true, writeCompactDirectorySeal(tx, seal)
				}
			}); err != nil {
				t.Fatal(err)
			}
			before, token := sourceLayoutWitness(t, s)
			if _, err := s.RepackSourceHeaders(ctx); err == nil {
				t.Fatal("source maintenance accepted damaged optional layout", mode)
			}
			if after, id := sourceLayoutWitness(t, s); after != before || id != token || originalTailEvidence(t, s) != original {
				t.Fatal("rejected physical layout changed original evidence or transaction")
			}
		})
	}
}

func TestSourceHeaderLayoutRejectsMaterializedCheckpoint(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
	if _, err := s.BuildCheckpoint(ctx, at, known); err != nil {
		t.Fatal(err)
	}
	before, token := sourceLayoutWitness(t, s)
	if _, err := s.RepackSourceHeaders(ctx); err == nil {
		t.Fatal("source maintenance invalidated a materialized checkpoint")
	}
	if after, id := sourceLayoutWitness(t, s); after != before || id != token {
		t.Fatal("checkpoint guard committed maintenance")
	}
	if ready, err := s.PrepareCheckpoint(ctx, at, known); err != nil || !ready {
		t.Fatal("checkpoint guard lost existing proof", err)
	}
}
