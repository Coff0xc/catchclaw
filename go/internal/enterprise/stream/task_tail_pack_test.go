package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// The optional pack never changes the original fact or relationship values.
func originalTailEvidence(t *testing.T, s *Store) [sha256.Size]byte {
	t.Helper()
	h := sha256.New()
	field := func(raw []byte) {
		_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(raw))))
		_, _ = h.Write(raw)
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{runsBucket, factBucket, joinBucket, gapBucket, taskBlocks} {
			field(name)
			if err := tx.Bucket(name).ForEach(func(k, v []byte) error {
				field(k)
				field(v)
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return [sha256.Size]byte(h.Sum(nil))
}

func checkPackedTailPage(ctx context.Context, s *Store, at, known time.Time, packed bool) error {
	want, err := referenceVisibility(ctx, s, at, known)
	if err != nil {
		return err
	}
	page, err := want.FirstPage()
	if err != nil {
		return err
	}
	var timing QueryTiming
	got, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{CompareFull: true, Timing: &timing})
	if err != nil {
		return err
	}
	actual, err := got.FirstPageWithTiming(&timing, true)
	if err != nil {
		return err
	}
	a, err := json.Marshal(page)
	if err != nil {
		return err
	}
	b, err := json.Marshal(actual)
	if err != nil {
		return err
	}
	if !bytes.Equal(a, b) || timing.TailState != "" || (timing.TailPackState == "read") != packed ||
		packed && (timing.Path != "tail" || timing.TailScan < 0 || timing.TailBoundary < 0 || timing.TailScan+timing.TailBoundary > timing.TaskExtend) {
		return fmt.Errorf("packed tail differs from independent historical page or selected wrong path: %+v", timing)
	}
	return nil
}

func TestPackedTailMigrationAndOrdinaryQueries(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
	if _, err := s.RepackTaskDirectory(ctx); err != nil {
		t.Fatal(err)
	}
	before, token := directoryState(t, s)
	original := originalTailEvidence(t, s)
	if err := checkPackedTailPage(ctx, s, at, known, false); err != nil {
		t.Fatal(err)
	}
	report, err := s.RepackTaskTail(ctx)
	if err != nil || report.Schema != "catchclaw.refund-task-tail-pack/v1" || report.Generation != before.Generation ||
		report.Base != before.Base || report.Runs != 1 || report.Facts != 1 || report.Bytes <= tailPackHeader {
		t.Fatal("unexpected packed tail maintenance report", report, err)
	}
	if after, id := directoryState(t, s); after != before || id != token+1 || originalTailEvidence(t, s) != original {
		t.Fatal("tail maintenance changed original evidence or source/index generation")
	}
	for _, event := range []int64{159, 165, 190} {
		for _, cutoff := range []int64{200, 239, 240, 241} {
			if err := checkPackedTailPage(ctx, s, time.Unix(event, 0).UTC(), time.Unix(cutoff, 0).UTC(), true); err != nil {
				t.Fatal(err)
			}
		}
	}
	var group sync.WaitGroup
	var failures [20]error
	for i := range failures {
		group.Go(func() {
			failures[i] = checkPackedTailPage(ctx, s, at, known, true)
		})
	}
	group.Wait()
	for _, err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	// Every ordinary query reads the tail independently; compact task
	// references retain their own verified layout after the new maintenance.
	var timing QueryTiming
	if _, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{Timing: &timing}); err != nil || timing.TaskCompactState == "" || timing.TailPackState != "read" || timing.TailState != "" {
		t.Fatal("separate compact layout or ordinary selection was lost", timing, err)
	}
	_, afterPack := directoryState(t, s)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.RepackTaskTail(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled maintenance succeeded", err)
	}
	if _, id := directoryState(t, s); id != afterPack {
		t.Fatal("canceled maintenance committed")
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
	if err := checkPackedTailPage(ctx, s, at, known, true); err != nil {
		t.Fatal(err)
	}
	prior := SourceSignal{SourceID: "ledger", State: "gap", At: time.Unix(175, 0).UTC(), KnownAt: time.Unix(210, 0).UTC(), EvidenceRef: "missing"}
	if got, err := s.Mark(prior); err != nil || !got.Replayed {
		t.Fatal("idempotent signal replay changed the layout", got, err)
	}
	if err := checkPackedTailPage(ctx, s, at, known, true); err != nil {
		t.Fatal(err)
	}
	// A known new write and an untracked older-writer transaction both
	// invalidate the snapshot-only optimization.
	if _, err := s.Mark(SourceSignal{SourceID: "ledger", State: "gap", At: time.Unix(180, 0).UTC(), KnownAt: time.Unix(250, 0).UTC(), EvidenceRef: "later"}); err != nil {
		t.Fatal(err)
	}
	if err := checkPackedTailPage(ctx, s, at, known, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RepackTaskTail(ctx); err != nil {
		t.Fatal(err)
	}
	if err := checkPackedTailPage(ctx, s, at, known, true); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(*bolt.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := checkPackedTailPage(ctx, s, at, known, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RepackTaskTail(ctx); err == nil {
		t.Fatal("maintenance accepted an unverified run interval")
	}
	if _, err := s.BuildTaskIndex(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		if tx.Bucket(packedTailBucket) != nil {
			return fmt.Errorf("standard index rebuild retained a packed tail")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := checkPackedTailPage(ctx, s, at, known, false); err != nil {
		t.Fatal(err)
	}
}

func TestPackedTailInvalidLayoutFallsBackWithoutPartialRows(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
	if _, err := s.RepackTaskTail(ctx); err != nil {
		t.Fatal(err)
	}
	var valid []byte
	if err := s.db.View(func(tx *bolt.Tx) error {
		valid = bytes.Clone(tx.Bucket(packedTailBucket).Get(packedTailData))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	original := originalTailEvidence(t, s)
	for _, test := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"delta", func(raw []byte) { raw[0] ^= 1 }},
		{"run-count", func(raw []byte) { binary.BigEndian.PutUint32(raw[sha256.Size:], ^uint32(0)) }},
		{"run-key", func(raw []byte) { raw[tailPackHeader] ^= 1 }},
		{"run-hash", func(raw []byte) { raw[tailPackHeader+sha256.Size] ^= 1 }},
		{"row-count", func(raw []byte) { binary.BigEndian.PutUint32(raw[tailPackHeader+2*sha256.Size:], maxOverlapFacts+1) }},
		{"run-bytes", func(raw []byte) { binary.BigEndian.PutUint32(raw[tailPackHeader+2*sha256.Size+4:], ^uint32(0)) }},
		{"row-bytes", func(raw []byte) { binary.BigEndian.PutUint32(raw[tailPackHeader+tailPackRunHeader+8:], ^uint32(0)) }},
		{"fact-hash-after-decoding", func(raw []byte) {
			// Change a valid raw fact without breaking its JSON or framing.
			index := bytes.Index(raw, []byte(`"external_event_id":"withdrawal"`))
			if index < 0 {
				t.Fatal("missing expected fixture evidence")
			}
			raw[index+len(`"external_event_id":"`)] = 'W'
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			broken := bytes.Clone(valid)
			test.mutate(broken)
			// Recompute the optional outer seal to exercise the independent
			// structure and original-run checks, including a late row failure.
			if err := s.updateFeed(func(tx *bolt.Tx, d *taskDelta) (bool, error) {
				return true, writePackedTail(ctx, tx, d, broken)
			}); err != nil {
				t.Fatal(err)
			}
			if err := checkPackedTailPage(ctx, s, at, known, false); err != nil {
				t.Fatal(err)
			}
		})
	}
	if originalTailEvidence(t, s) != original {
		t.Fatal("damaged optional data rewrote original evidence")
	}
}

func TestPackedTailRejectsCheckpointAndBoundedEncoding(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	before, token := directoryState(t, s)
	rollback := errors.New("fixture rollback")
	if err := s.db.Update(func(tx *bolt.Tx) error {
		d := pendingDelta(tx)
		cursor := tx.Bucket(factBucket).Cursor()
		key, _ := cursor.Seek(d.runs[0].key[:])
		if err := tx.Bucket(factBucket).Put(bytes.Clone(key), make([]byte, maxBlockBytes+1)); err != nil {
			return err
		}
		if raw, count, err := encodePackedTail(ctx, tx, d); err == nil || raw != nil || count != 0 {
			t.Fatal("oversized tail published partial rows", err)
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if after, id := directoryState(t, s); after != before || id != token {
		t.Fatal("rejected encoding changed the authoritative directory")
	}
	at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
	if _, err := s.BuildCheckpoint(ctx, at, known); err != nil {
		t.Fatal(err)
	}
	_, token = directoryState(t, s)
	if _, err := s.RepackTaskTail(ctx); err == nil {
		t.Fatal("tail maintenance invalidated a materialized checkpoint")
	}
	if _, id := directoryState(t, s); id != token {
		t.Fatal("rejected checkpoint maintenance committed")
	}
	if ready, err := s.PrepareCheckpoint(ctx, at, known); err != nil || !ready {
		t.Fatal("checkpoint became unavailable", err)
	}
}
