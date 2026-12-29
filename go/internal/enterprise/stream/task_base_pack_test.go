package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestPackedBaseReferenceLayout(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "base.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	rawA, rawB := []byte("first segment"), []byte("second segment contains a slice")
	idA, idB := sha256.Sum256(rawA), sha256.Sum256(rawB)
	chunk := rawB[7:14]
	digest := sha256.Sum256(chunk)
	whole := idA[:]
	part := binary.BigEndian.AppendUint32(bytes.Clone(idB[:]), 7)
	part = binary.BigEndian.AppendUint32(part, uint32(len(chunk)))
	part = append(part, digest[:]...)
	d := &taskDelta{base: 5, through: 5}
	var index, data []byte
	if err := db.Update(func(tx *bolt.Tx) error {
		dir, err := tx.CreateBucket(taskDirectory)
		if err != nil {
			return err
		}
		blocks, err := tx.CreateBucket(taskBlocks)
		if err != nil {
			return err
		}
		for i, ref := range [][]byte{part, part, whole} {
			var key relationKey
			key[0] = byte(i)
			if err := dir.Put(key[:], ref); err != nil {
				return err
			}
		}
		if err := blocks.Put(idA[:], rawA); err != nil {
			return err
		}
		if err := blocks.Put(idB[:], rawB); err != nil {
			return err
		}
		var tasks int
		index, data, tasks, err = encodePackedBase(ctx, dir, blocks, len(rawA)+len(rawB))
		if err != nil || tasks != 3 || len(index) != basePackHeader+2*basePackRow ||
			!bytes.Equal(data, append(bytes.Clone(rawB), rawA...)) {
			t.Fatal("base layout did not keep first-task order / shared segments", tasks, err)
		}
		if digest := sha256.Sum256(data); !bytes.Equal(digest[:], index[8:basePackHeader]) {
			t.Fatal("payload digest did not cover all original segments")
		}
		if shortIndex, shortData, count, err := encodePackedBase(ctx, dir, blocks, len(data)-1); err == nil || shortIndex != nil || shortData != nil || count != 0 {
			t.Fatal("bounded preparation published partial data", err)
		}
		return writePackedBase(ctx, tx, d, index, data)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.View(func(tx *bolt.Tx) error {
		for _, tc := range []struct{ ref, want []byte }{{whole, rawA}, {part, chunk}} {
			if got := readPackedBaseBlock(ctx, tx, d, tc.ref); !bytes.Equal(got, tc.want) {
				t.Fatal("packed block lost original slice", string(got), string(tc.want))
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func([]byte, []byte)
	}{
		{"count", func(index, _ []byte) { binary.BigEndian.PutUint32(index, ^uint32(0)) }},
		{"length", func(index, _ []byte) { binary.BigEndian.PutUint32(index[4:], ^uint32(0)) }},
		{"offset", func(index, _ []byte) {
			for i := basePackHeader; i < len(index); i += basePackRow {
				if bytes.Equal(index[i:i+sha256.Size], idB[:]) {
					binary.BigEndian.PutUint32(index[i+sha256.Size:], ^uint32(0))
				}
			}
		}},
		{"payload", func(_, data []byte) { data[7] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badIndex, badData := bytes.Clone(index), bytes.Clone(data)
			tc.mutate(badIndex, badData)
			if err := db.Update(func(tx *bolt.Tx) error { return writePackedBase(ctx, tx, d, badIndex, badData) }); err != nil {
				t.Fatal(err)
			}
			if err := db.View(func(tx *bolt.Tx) error {
				if got := readPackedBaseBlock(ctx, tx, d, part); got != nil {
					t.Fatal("invalid selected packed block passed independent verification")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPackedBaseOrdinaryReplayAndMaintenance(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
	if _, err := s.RepackTaskDirectory(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RepackTaskTail(ctx); err != nil {
		t.Fatal(err)
	}
	before, token := directoryState(t, s)
	original := originalTailEvidence(t, s)
	check := func(s *Store, at, known time.Time, packed, tail bool) error {
		if err := checkPackedTailPage(ctx, s, at, known, tail); err != nil {
			return err
		}
		var timing QueryTiming
		result, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{Timing: &timing, CompareFull: true})
		if err != nil {
			return err
		}
		if (timing.TaskBasePackState == "read") != packed || timing.TaskCompactState == "" || !result.ComparedFullReplay {
			return errors.New("unexpected packed base or compact directory state")
		}
		return nil
	}
	if err := check(s, at, known, false, true); err != nil {
		t.Fatal(err)
	}
	report, err := s.RepackTaskBase(ctx)
	if err != nil || report.Schema != "catchclaw.refund-task-base-pack/v1" ||
		report.Generation != before.Generation || report.Base != before.Base ||
		report.Tasks != before.Rows[2] || report.Segments == 0 || report.Bytes == 0 || !report.PreservedTail {
		t.Fatal("base maintenance report", report, err)
	}
	if after, id := directoryState(t, s); after != before || id != token+1 || originalTailEvidence(t, s) != original {
		t.Fatal("base maintenance changed original evidence or generation")
	}
	t.Logf("prepared %d tasks over %d segments, %d payload bytes, %d directory bytes, payload=%s", report.Tasks, report.Segments, report.Bytes, report.DirectoryBytes, report.PayloadDigest)
	for _, event := range []int64{159, 165, 190} {
		for _, cutoff := range []int64{200, 239, 240, 241} {
			if err := check(s, time.Unix(event, 0).UTC(), time.Unix(cutoff, 0).UTC(), true, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	var failures [4]error
	var readers sync.WaitGroup
	for i := range failures {
		readers.Go(func() { failures[i] = check(s, at, known, true, true) })
	}
	readers.Wait()
	for _, err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	// A current optional layout never changes the old block/event readers.
	want, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{EventOnly: true, CompareFull: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, options := range []QueryOptions{{ReadSegments: true}, {}} {
		var timing QueryTiming
		options.Timing = &timing
		got, err := s.QueryWithOptions(ctx, "refund", at, known, options)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(want.Report)
		b, _ := json.Marshal(got.Report)
		if !bytes.Equal(a, b) || options.ReadSegments && timing.TaskBasePackState != "" {
			t.Fatal("base maintenance changed the explicit old read path")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.RepackTaskBase(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled base maintenance succeeded", err)
	}
	if _, id := directoryState(t, s); id != token+1 {
		t.Fatal("canceled base maintenance committed")
	}
	path, policy, scope := s.db.Path(), s.policy, s.scope
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, policy, scope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := check(s, at, known, true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Mark(SourceSignal{SourceID: "ledger", State: "gap", At: time.Unix(180, 0).UTC(), KnownAt: time.Unix(250, 0).UTC(), EvidenceRef: "later"}); err != nil {
		t.Fatal(err)
	}
	if err := check(s, at, known, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BuildTaskIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		if tx.Bucket(packedBaseBucket) != nil {
			t.Fatal("standard index rebuild retained stale packed base")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPackedBaseGuardsAndFallback(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
	report, err := s.RepackTaskBase(ctx)
	if err != nil || report.PreservedTail {
		t.Fatal("ordinary index without optional tail failed", report, err)
	}
	var index, data []byte
	if err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(packedBaseBucket)
		index, data = bytes.Clone(b.Get(packedBaseDirectory)), bytes.Clone(b.Get(packedBaseData))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	original := originalTailEvidence(t, s)
	// Keep a valid directory and current seal but corrupt the selected extent.
	bad := bytes.Clone(data)
	for i := range bad {
		bad[i] ^= 1
	}
	if err := s.updateFeed(func(tx *bolt.Tx, d *taskDelta) (bool, error) {
		return true, writePackedBase(ctx, tx, d, index, bad)
	}); err != nil {
		t.Fatal(err)
	}
	var timing QueryTiming
	got, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{Timing: &timing, CompareFull: true})
	if err != nil || !got.ComparedFullReplay || timing.TaskBasePackState != "" || timing.Path != "tail" || originalTailEvidence(t, s) != original {
		t.Fatal("invalid packed base did not fall back to original blocks", timing, err)
	}
	// A malformed original target prevents maintenance; the write rolls back.
	rollback := errors.New("rollback fixture")
	if err := s.db.Update(func(tx *bolt.Tx) error {
		dir := tx.Bucket(taskDirectory)
		k, v := dir.Cursor().First()
		ref := bytes.Clone(v)
		ref[0] ^= 1
		if err := dir.Put(bytes.Clone(k), ref); err != nil {
			return err
		}
		if data, index, count, err := encodePackedBase(ctx, dir, tx.Bucket(taskBlocks), maxPackedBaseBytes); err == nil || data != nil || index != nil || count != 0 {
			t.Fatal("invalid original accepted by base preparation", err)
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if _, err := s.BuildCheckpoint(ctx, at, known); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RepackTaskBase(ctx); err == nil {
		t.Fatal("repacked base while materialized checkpoint existed")
	}
	if ok, err := s.PrepareCheckpoint(ctx, at, known); err != nil || !ok {
		t.Fatal("rejected maintenance invalidated checkpoint", err)
	}
}
