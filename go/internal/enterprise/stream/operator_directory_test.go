package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Test-only. The writer never accepts a list of buckets or an arbitrary
// database. Reuse the checkpoint packer for its two authoritative trees.
type directoryProof struct {
	Generation, Base uint64
	Rows             [3]int
	Digest           [sha256.Size]byte
}

// Compare original values, their order and bucket sequences. The tail's
// transaction seal must be valid in each snapshot. Compare its contents
// excluding only that seal and the checksum that covers it.
func proveDirectories(ctx context.Context, tx *bolt.Tx, token int) (directoryProof, error) {
	var proof directoryProof
	d := loadDelta(tx, nil)
	if d == nil || d.base == 0 {
		return proof, errors.New("missing current task index")
	}
	proof.Generation, proof.Base = d.through, d.base
	h := sha256.New()
	field := func(b []byte) {
		_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
		_, _ = h.Write(b)
	}
	meta := tx.Bucket(metaBucket)
	field(meta.Get(policyKey))
	field(meta.Get(taskDeltaKey))
	if d.base != d.through {
		if len(d.readRuns(tx, token)) == 0 {
			return proof, errors.New("unverified incremental runs")
		}
		raw := meta.Get(taskTailKey)
		field(raw[8 : len(raw)-sha256.Size])
	}
	for i, name := range [][]byte{runsBucket, timeBucket, taskDirectory} {
		bucket := tx.Bucket(name)
		if bucket == nil {
			return proof, errors.New("missing directory")
		}
		field(name)
		field(binary.BigEndian.AppendUint64(nil, bucket.Sequence()))
		budget := maxCatalogBytes
		err := bucket.ForEach(func(k, v []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if v == nil || proof.Rows[i] >= maxCheckpointTasks || len(k)+len(v) > budget {
				return errors.New("directory exceeds study limits")
			}
			if bytes.Equal(name, taskDirectory) && (len(k) != len(relationKey{}) || len(v) != sha256.Size && len(v) != 2*sha256.Size+8) {
				return errors.New("unexpected task reference")
			}
			proof.Rows[i]++
			budget -= len(k) + len(v)
			field(k)
			field(v)
			return nil
		})
		if err != nil {
			return proof, err
		}
	}
	copy(proof.Digest[:], h.Sum(nil))
	return proof, ctx.Err()
}

// This third tree holds only task references. Leave the compressed
// payloads to the ordinary reader, including its digest and fallback rules.
func packTaskReferences(ctx context.Context, tx *bolt.Tx) error {
	old := tx.Bucket(taskDirectory)
	seq := old.Sequence()
	type row struct {
		task relationKey
		ref  []byte
	}
	var rows []row
	// proveDirectories bounded this exact transaction before the copy.
	if err := old.ForEach(func(k, v []byte) error {
		rows = append(rows, row{relationKey(k), bytes.Clone(v)})
		return ctx.Err()
	}); err != nil {
		return err
	}
	if err := tx.DeleteBucket(taskDirectory); err != nil {
		return err
	}
	b, err := tx.CreateBucket(taskDirectory)
	if err != nil {
		return err
	}
	b.FillPercent = 0.95
	if err := b.SetSequence(seq); err != nil {
		return err
	}
	for _, r := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := b.Put(r.task[:], r.ref); err != nil {
			return err
		}
	}
	return nil
}

func stageDirectories(ctx context.Context, s *Store, tx *bolt.Tx) error {
	// Reject even a legacy checkpoint. Rebinding or invalidating a saved
	// projection is outside this layout-only experiment.
	if tx.Bucket(checkpointBucket) != nil {
		return errors.New("checkpoint present")
	}
	if err := s.authorizeCheckpoint(tx); err != nil {
		return err
	}
	before, err := proveDirectories(ctx, tx, tx.ID()-1)
	if err != nil {
		return err
	}
	var end [12]byte
	for i := range end {
		end[i] = 0xff
	}
	all, err := s.readVisibleRuns(ctx, tx, before.Generation, end)
	if err != nil {
		return err
	}
	if len(all.positions) != before.Rows[0] || len(all.batches) != before.Rows[1] {
		return errors.New("clock and original sources differ")
	}
	for _, name := range [][]byte{runsBucket, timeBucket} {
		if err := repackSourceBucket(ctx, tx, name); err != nil {
			return err
		}
	}
	if err := packTaskReferences(ctx, tx); err != nil {
		return err
	}
	after, err := proveDirectories(ctx, tx, tx.ID()-1)
	if err != nil {
		return err
	}
	if before != after {
		return errors.New("directory contents changed")
	}
	return ctx.Err()
}

func packDirectories(ctx context.Context, s *Store) error {
	// updateFeed rebinds a valid incremental seal only on successful commit.
	return s.updateFeed(func(tx *bolt.Tx, _ *taskDelta) (bool, error) {
		return true, stageDirectories(ctx, s, tx)
	})
}

func directoryState(t *testing.T, s *Store) (directoryProof, int) {
	t.Helper()
	var proof directoryProof
	var id int
	err := s.db.View(func(tx *bolt.Tx) error {
		id = tx.ID()
		var err error
		proof, err = proveDirectories(t.Context(), tx, id)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return proof, id
}

func TestRefundDirectoryStudy(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	before, id := directoryState(t, s)
	path, policy, scope := s.db.Path(), s.policy, s.scope
	verify := func(reader *Store) {
		t.Helper()
		got, tx := directoryState(t, reader)
		if before != got || tx != id {
			t.Fatal("unexpected directory or transaction", tx, id)
		}
		for _, k := range []int64{240, 200, 210, 230, 239, 240} {
			if err := checkVisibilityReplay(ctx, reader, time.Unix(190, 0).UTC(), time.Unix(k, 0).UTC()); err != nil {
				t.Fatal(err)
			}
		}
		var tm QueryTiming
		_, err := reader.QueryWithOptions(ctx, "refund", time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC(), QueryOptions{Timing: &tm})
		if err != nil || tm.Path != "tail" {
			t.Fatalf("lost incremental path %q: %v", tm.Path, err)
		}
	}
	verify(s)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := packDirectories(canceled, s); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation", err)
	}
	stop := errors.New("stop after the third directory")
	err := s.updateFeed(func(tx *bolt.Tx, _ *taskDelta) (bool, error) {
		if err := stageDirectories(ctx, s, tx); err != nil {
			return false, err
		}
		return false, stop
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
	verify(s)
	for range 2 {
		if err := packDirectories(ctx, s); err != nil {
			t.Fatal(err)
		}
		id++
		verify(s)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := Open(path, policy, scope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	verify(reader)
	if err := packDirectories(ctx, reader); err == nil {
		t.Fatal("changed a read-only copy")
	}
	verify(reader)
}

func TestRefundDirectoryStudyWithoutIncrementalRuns(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	if _, err := s.BuildTaskIndex(ctx); err != nil {
		t.Fatal(err)
	}
	before, id := directoryState(t, s)
	if before.Base != before.Generation {
		t.Fatal("fresh index has an unexpected tail")
	}
	if err := packDirectories(ctx, s); err != nil {
		t.Fatal(err)
	}
	after, next := directoryState(t, s)
	if before != after || next != id+1 {
		t.Fatal("rewrote the base of a complete task index")
	}
	for _, k := range []int64{239, 240} {
		if err := checkVisibilityReplay(ctx, s, time.Unix(190, 0).UTC(), time.Unix(k, 0).UTC()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRefundDirectoryStudyNextGeneration(t *testing.T) {
	s := visibilityRefund(t)
	before, id := directoryState(t, s)
	if err := packDirectories(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	for i, state := range []string{"gap", "reconciled"} {
		marker := SourceSignal{SourceID: "ledger", State: state, At: time.Unix(185+int64(i), 0).UTC(),
			KnownAt: time.Unix(250+int64(i), 0).UTC(), EvidenceRef: "next-" + state}
		for attempt := range 2 {
			commit, err := s.Mark(marker)
			if err != nil || commit.Replayed != (attempt == 1) || commit.Generation != before.Generation+uint64(i)+1 {
				t.Fatal("lost or duplicate marker", commit, err)
			}
		}
		after, txn := directoryState(t, s)
		if txn != id+2+i || before.Base != after.Base || before.Rows != after.Rows {
			t.Fatal("replay changed transaction or index")
		}
		var tm QueryTiming
		v, err := s.QueryWithOptions(t.Context(), "refund", time.Unix(190, 0).UTC(), marker.KnownAt, QueryOptions{Timing: &tm, CompareFull: true})
		if err != nil || tm.Path != "tail" || len(v.Gaps) != 1-i || !v.ComparedFullReplay || v.Generation != after.Generation {
			t.Fatal("incremental coverage differs after layout maintenance", err)
		}
	}
}

func TestRefundDirectoryStudyGuards(t *testing.T) {
	for _, kind := range []string{"checkpoint", "untracked", "foreign", "sequence", "directory", "clock", "budget"} {
		t.Run(kind, func(t *testing.T) {
			s := visibilityRefund(t)
			if kind == "checkpoint" {
				at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
				if _, err := s.BuildCheckpoint(t.Context(), at, known); err != nil {
					t.Fatal(err)
				}
				_, base := directoryState(t, s)
				if err := packDirectories(t.Context(), s); err == nil {
					t.Fatal("silently invalidated a checkpoint")
				}
				_, id := directoryState(t, s)
				ready, err := s.PrepareCheckpoint(t.Context(), at, known)
				if err != nil || !ready || id != base {
					t.Fatal("lost checkpoint", err)
				}
				return
			}
			if kind == "untracked" {
				if err := s.db.Update(func(*bolt.Tx) error { return nil }); err != nil {
					t.Fatal(err)
				}
				if err := packDirectories(t.Context(), s); err == nil {
					t.Fatal("revived a stale tail")
				}
				return
			}
			before, id := directoryState(t, s)
			// Keep every fault and its rejected repair in a rolled-back fixture.
			failed := errors.New("rejected inside fixture")
			err := s.db.Update(func(tx *bolt.Tx) error {
				d := tx.Bucket(taskDirectory)
				var err error
				switch kind {
				case "foreign":
					err = tx.Bucket(metaBucket).Put(policyKey, []byte("other"))
				case "sequence":
					err = d.SetSequence(d.Sequence() + 1)
				case "directory":
					err = d.Put([]byte("short"), []byte("bad"))
				case "clock":
					k, _ := tx.Bucket(timeBucket).Cursor().First()
					err = tx.Bucket(timeBucket).Delete(bytes.Clone(k))
				case "budget":
					err = d.Put([]byte("extra"), make([]byte, maxCatalogBytes))
				}
				if err != nil {
					return err
				}
				if err := stageDirectories(t.Context(), s, tx); err == nil {
					return fmt.Errorf("accepted %s", kind)
				}
				return failed
			})
			if !errors.Is(err, failed) {
				t.Fatal(err)
			}
			after, next := directoryState(t, s)
			if before != after || next != id {
				t.Fatal("changed guarded input")
			}
		})
	}
}
