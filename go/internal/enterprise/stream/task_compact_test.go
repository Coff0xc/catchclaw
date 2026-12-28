package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestCompactReferenceLayoutBounds(t *testing.T) {
	ctx := t.Context()
	db, err := bolt.Open(filepath.Join(t.TempDir(), "compact.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	segment := sha256.Sum256([]byte("segment"))
	chunk := sha256.Sum256([]byte("chunk"))
	ref := append(bytes.Clone(segment[:]), binary.BigEndian.AppendUint64(nil, 1<<32|2)...)
	ref = append(ref, chunk[:]...)
	key := func(i int) relationKey {
		var k relationKey
		binary.BigEndian.PutUint32(k[:], uint32(i))
		return k
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucket(taskDirectory)
		if err != nil {
			return err
		}
		for i := range maxCompactTasks {
			k := key(i)
			value := ref
			if i%2 == 0 {
				value = segment[:]
			}
			if err := b.Put(k[:], value); err != nil {
				return err
			}
		}
		raw, count, err := encodeCompactReferences(ctx, b)
		if err != nil || count != maxCompactTasks || len(raw) != compactHeader+sha256.Size+count*compactRow {
			t.Fatalf("compact boundary failed: %d/%d %v", count, len(raw), err)
		}
		if err := writeCompactReferences(ctx, tx, 0, 0, raw); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var reads compactReferenceReads
	if err := db.View(func(tx *bolt.Tx) error {
		for _, i := range []int{0, 1, maxCompactTasks - 1, maxCompactTasks} {
			k := key(i)
			want := tx.Bucket(taskDirectory).Get(k[:])
			if got := reads.lookup(ctx, tx, &taskDelta{}, k, nil); !bytes.Equal(want, got) {
				t.Fatalf("reference %d changed", i)
			}
		}
		original := bytes.Clone(tx.Bucket(compactTaskBucket).Get(compactTaskData))
		for _, mutate := range []func([]byte){
			func(raw []byte) { binary.BigEndian.PutUint32(raw, ^uint32(0)) },
			func(raw []byte) { binary.BigEndian.PutUint16(raw[compactHeader+2*sha256.Size:], 1) },
			func(raw []byte) { raw[compactHeader+sha256.Size+compactRow] = 0xFF },
			func(raw []byte) { raw[compactHeader+sha256.Size+compactRow-1] ^= 1 },
		} {
			raw := bytes.Clone(original)
			mutate(raw)
			if decodeCompactReferences(ctx, raw, compactSeal{digest: sha256.Sum256(raw)}) != nil {
				t.Fatal("malformed compact structure passed its checksum")
			}
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if decodeCompactReferences(canceled, original, compactSeal{digest: sha256.Sum256(original)}) != nil {
			t.Fatal("canceled decode returned a directory")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		k := key(maxCompactTasks)
		b := tx.Bucket(taskDirectory)
		if err := b.Put(k[:], ref); err != nil {
			return err
		}
		if raw, count, err := encodeCompactReferences(ctx, b); raw != nil || count != 0 || !errors.Is(err, errCompactLimit) {
			t.Fatal("oversized compact layout published partial rows", len(raw), count, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCompactDirectoryMigrationAndConcurrentReplay(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
	if _, err := s.RepackTaskDirectory(ctx); err != nil {
		t.Fatal(err)
	}
	marker := SourceSignal{SourceID: "ledger", State: "gap", At: time.Unix(250, 0).UTC(), KnownAt: time.Unix(260, 0).UTC(), EvidenceRef: "later-gap"}
	for i := range 2 {
		commit, err := s.Mark(marker)
		if err != nil || commit.Replayed != (i == 1) {
			t.Fatal("compact directory lost an idempotent feed commit", commit, err)
		}
	}
	query := func() string {
		t.Helper()
		var timing QueryTiming
		if _, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{CompareFull: true, Timing: &timing}); err != nil {
			t.Error(err)
		}
		return timing.TaskCompactState
	}
	// A supported feed commit must carry the compact seal and no rows.
	const readers = 20
	start := make(chan struct{})
	states := make(chan string, readers)
	var wg sync.WaitGroup
	for range readers {
		wg.Go(func() {
			<-start
			states <- query()
		})
	}
	close(start)
	wg.Wait()
	close(states)
	loads := 0
	for state := range states {
		if state == "load" {
			loads++
		} else if state != "reuse" {
			t.Fatalf("compact directory was not selected: %q", state)
		}
	}
	if loads != 1 {
		t.Fatal("expected one verified compact directory read", loads)
	}
	if err := checkVisibilityReplay(ctx, s, at, known); err != nil {
		t.Fatal(err)
	}
	// Simulate a compatible predecessor without the optional layout. The
	// authoritative index and the verified run summaries remain current.
	if err := s.updateFeed(func(tx *bolt.Tx, _ *taskDelta) (bool, error) {
		return true, tx.DeleteBucket(compactTaskBucket)
	}); err != nil {
		t.Fatal(err)
	}
	before, token := directoryState(t, s)
	if state := query(); state != "" {
		t.Fatal("legacy directory unexpectedly selected compact rows", state)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.RepackTaskDirectory(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("migration ignored cancellation", err)
	}
	if got, id := directoryState(t, s); got != before || id != token {
		t.Fatal("canceled migration committed")
	}
	report, err := s.RepackTaskDirectory(ctx)
	if err != nil || report.Schema != "catchclaw.refund-task-compact/v1" || report.Tasks != before.Rows[2] || report.Base != before.Base || report.Generation != before.Generation || report.Bytes == 0 {
		t.Fatal("invalid migration report", report, err)
	}
	if got, id := directoryState(t, s); got != before || id != token+1 {
		t.Fatal("migration changed authoritative references or journals")
	}
	if query() != "load" || query() != "reuse" {
		t.Fatal("migrated directory was not verified and reused")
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
	if query() != "load" {
		t.Fatal("restart lost the compact directory")
	}
	// An untracked commit must disable even a previously cached directory.
	if err := s.db.Update(func(*bolt.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if state := query(); state != "" {
		t.Fatal("stale snapshot was reused", state)
	}
	if _, err := s.RepackTaskDirectory(ctx); err == nil {
		t.Fatal("migration revived an unverified incremental run journal")
	}
	if err := checkVisibilityReplay(ctx, s, at, known); err != nil {
		t.Fatal(err)
	}
}

func TestCompactDirectoryDamagedLayoutFallsBack(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
	if err := s.updateFeed(func(tx *bolt.Tx, d *taskDelta) (bool, error) {
		// A matching seal cannot make a structurally malformed directory valid.
		return true, writeCompactReferences(ctx, tx, d.base, d.through, []byte("broken"))
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		var timing QueryTiming
		if _, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{CompareFull: true, Timing: &timing}); err != nil || timing.TaskCompactState != "" || timing.Path != "tail" {
			t.Fatalf("damaged layout changed ordinary fallback: %+v %v", timing, err)
		}
	}
	if err := checkVisibilityReplay(ctx, s, at, known); err != nil {
		t.Fatal(err)
	}
}

func TestCompactDirectoryDoesNotInvalidateCheckpoint(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
	if _, err := s.BuildCheckpoint(ctx, at, known); err != nil {
		t.Fatal(err)
	}
	_, token := directoryState(t, s)
	if _, err := s.RepackTaskDirectory(ctx); err == nil {
		t.Fatal("directory maintenance invalidated a materialized checkpoint")
	}
	if _, id := directoryState(t, s); id != token {
		t.Fatal("rejected directory maintenance committed")
	}
	if ready, err := s.PrepareCheckpoint(ctx, at, known); err != nil || !ready {
		t.Fatal("checkpoint became unavailable", err)
	}
}

func TestCompactDirectoryRejectsInvalidTargets(t *testing.T) {
	for _, kind := range []string{"dangling", "outside-range", "chunk-digest", "segment-digest"} {
		t.Run(kind, func(t *testing.T) {
			s := visibilityRefund(t)
			ctx := t.Context()
			if err := s.updateFeed(func(tx *bolt.Tx, _ *taskDelta) (bool, error) {
				directory, blocks := tx.Bucket(taskDirectory), tx.Bucket(taskBlocks)
				key, ref := directory.Cursor().First()
				key = bytes.Clone(key)
				id := bytes.Clone(ref[:sha256.Size])
				switch kind {
				case "dangling":
					return true, directory.Put(key, bytes.Repeat([]byte{0xff}, sha256.Size))
				case "segment-digest":
					return true, blocks.Put(id, []byte("damaged segment"))
				}
				offset := uint32(0)
				if kind == "outside-range" {
					offset = ^uint32(0)
				}
				bad := binary.BigEndian.AppendUint32(id, offset)
				bad = binary.BigEndian.AppendUint32(bad, 1)
				bad = append(bad, bytes.Repeat([]byte{0xff}, sha256.Size)...)
				return true, directory.Put(key, bad)
			}); err != nil {
				t.Fatal(err)
			}
			before, token := directoryState(t, s)
			if report, err := s.RepackTaskDirectory(ctx); err == nil || report != (TaskDirectoryReport{}) {
				t.Fatal("accepted an invalid original target", report, err)
			}
			if after, next := directoryState(t, s); after != before || next != token {
				t.Fatal("rejected migration changed the authoritative directory")
			}
			if err := s.db.View(func(tx *bolt.Tx) error {
				if tx.Bucket(compactTaskBucket) != nil {
					t.Fatal("failed migration published a compact directory")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
			if err := checkVisibilityReplay(ctx, s, at, known); err != nil {
				t.Fatal(err)
			}
		})
	}
}
