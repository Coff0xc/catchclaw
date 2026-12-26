package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

func TestComponentsMergeTransitiveRelationships(t *testing.T) {
	a, b := relation('t', "A"), relation('t', "B")
	op, payment := relation('o', "op"), relation('x', "p")
	// The same spelling across relationship kinds must not merge tasks.
	other := relation('o', "A")
	refs := [][]relationKey{{a}, {b}, {op, payment}, {other}, {a, op}, {payment, b}, {a, a}}
	for offset := range refs {
		var graph components
		for i := range refs {
			graph.add(refs[(i+offset)%len(refs)])
		}
		root := graph.root(graph.owners[a])
		for _, key := range []relationKey{b, op, payment} {
			if graph.root(graph.owners[key]) != root {
				t.Fatalf("lost a transitive link at offset %d", offset)
			}
		}
		if graph.root(graph.owners[other]) == root {
			t.Fatal("a task and operation with the same name were joined")
		}
	}
}

func TestSegmentRangesAreCheckedIndependently(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "segments.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	keys := []relationKey{relation('t', "first"), relation('t', "next"), relation('t', "large")}
	values := [][]byte{[]byte("abc"), []byte("xyz"), bytes.Repeat([]byte{'!'}, segmentTarget)}
	if err := db.Update(func(tx *bolt.Tx) error {
		dir, err := tx.CreateBucket(taskDirectory)
		if err != nil {
			return err
		}
		blocks, err := tx.CreateBucket(taskBlocks)
		if err != nil {
			return err
		}
		writer := segmentWriter{directory: dir, blocks: blocks}
		for i, key := range keys {
			if err := writer.add([]relationKey{key}, values[i]); err != nil {
				return err
			}
		}
		return writer.flush()
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.View(func(tx *bolt.Tx) error {
		dir, blocks := tx.Bucket(taskDirectory), tx.Bucket(taskBlocks)
		for i, key := range keys {
			ref := dir.Get(key[:])
			if !bytes.Equal(blockAt(ref, blocks.Get), values[i]) {
				t.Fatalf("wrong bytes for block %d", i)
			}
		}
		first, next := dir.Get(keys[0][:]), dir.Get(keys[1][:])
		var reads segmentReads
		for i := range 2 {
			got, directory, payload := reads.read(t.Context(), dir, blocks, keys[i])
			if directory < 0 || payload < 0 || !bytes.Equal(got, values[i]) {
				t.Fatal("on-demand segment read changed the selected bytes")
			}
		}
		if !bytes.Equal(first[:sha256.Size], next[:sha256.Size]) || len(dir.Get(keys[2][:])) != sha256.Size {
			t.Fatal("unexpected component layout")
		}
		bad := bytes.Clone(next)
		binary.BigEndian.PutUint32(bad[sha256.Size:], ^uint32(0))
		if blockAt(bad, blocks.Get) != nil || blockAt(bad[:8], blocks.Get) != nil {
			t.Fatal("invalid block range was accepted")
		}
		binary.BigEndian.PutUint32(bad[sha256.Size:], 0)
		if blockAt(bad, blocks.Get) != nil {
			t.Fatal("a valid range for a different task passed its digest check")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		blocks := tx.Bucket(taskBlocks)
		id := bytes.Clone(tx.Bucket(taskDirectory).Get(keys[0][:])[:sha256.Size])
		raw := bytes.Clone(blocks.Get(id))
		raw[len(raw)-1] ^= 1
		return blocks.Put(id, raw)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.View(func(tx *bolt.Tx) error {
		dir, blocks := tx.Bucket(taskDirectory), tx.Bucket(taskBlocks)
		var reads segmentReads
		damaged, _, _ := reads.read(t.Context(), dir, blocks, keys[0])
		if !bytes.Equal(blockAt(dir.Get(keys[0][:]), blocks.Get), values[0]) || damaged != nil {
			t.Fatal("first read missed damage elsewhere in the segment")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestOversizedComponentUsesOnlyTheEventIndex(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "index.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{metaBucket, factBucket} {
			if _, err := tx.CreateBucket(name); err != nil {
				return err
			}
		}
		var key factKey
		fact := ingest.Observation{Kind: ingest.BehaviorTaskKind, Facts: json.RawMessage(`{"task_id":"wide"}`),
			Revision: string(bytes.Repeat([]byte{'x'}, maxBlockBytes))}
		if err := putJSON(tx.Bucket(factBucket), key[:], fact); err != nil {
			return err
		}
		key[0]++
		fact.Revision, fact.Facts = "small", json.RawMessage(`{"task_id":"narrow"}`)
		fact.ID = "narrow"
		return putJSON(tx.Bucket(factBucket), key[:], fact)
	}); err != nil {
		t.Fatal(err)
	}
	store := &Store{db: db}
	report, err := store.BuildTaskIndex(ctx)
	if err != nil || report.SkippedTasks != 1 || report.Tasks != 1 || report.Observations != 1 {
		t.Fatalf("wrong fallback counts: %+v %v", report, err)
	}
	if err := db.View(func(tx *bolt.Tx) error {
		if len(store.taskBlock(ctx, tx, relation('t', "wide"), false).raw) != 0 {
			t.Fatal("oversized component published a partial task")
		}
		if len(store.taskBlock(ctx, tx, relation('t', "narrow"), false).raw) == 0 {
			t.Fatal("oversized component suppressed an independent task")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
