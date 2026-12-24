package stream

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

type taskCache struct {
	generation uint64
	byTask     map[relationKey][]byte
}

func taskBuckets(tx *bolt.Tx, generation uint64) (*bolt.Bucket, *bolt.Bucket, bool) {
	dir, blocks := tx.Bucket(taskDirectory), tx.Bucket(taskBlocks)
	ok := dir != nil && blocks != nil && dir.Sequence() == generation && blocks.Sequence() == generation
	return dir, blocks, ok
}

// PreloadTaskIndex is optional for a long-lived query process. Its budget
// covers compressed payload bytes. Tasks sharing a block also share its buffer.
// The complete cache is published only after a single verified read snapshot.
func (s *Store) PreloadTaskIndex(ctx context.Context, budget int64) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if budget <= 0 {
		return 0, fmt.Errorf("a positive preload byte budget is required")
	}
	cache := &taskCache{byTask: map[relationKey][]byte{}}
	var size int64
	err := s.db.View(func(tx *bolt.Tx) error {
		cache.generation = tx.Bucket(metaBucket).Sequence()
		directory, blocks, ok := taskBuckets(tx, cache.generation)
		if !ok {
			return fmt.Errorf("no task index for the current refund generation")
		}
		payloads := map[[sha256.Size]byte][]byte{}
		if err := blocks.ForEach(func(id, raw []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			digest := sha256.Sum256(raw)
			if !bytes.Equal(digest[:], id) {
				return fmt.Errorf("damaged refund task block")
			}
			size += int64(len(raw))
			if size > budget {
				return fmt.Errorf("compressed task blocks exceed preload budget")
			}
			payloads[digest] = bytes.Clone(raw)
			return nil
		}); err != nil {
			return err
		}
		get := func(id []byte) []byte { return payloads[[sha256.Size]byte(id)] }
		return directory.ForEach(func(key, ref []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			block := blockAt(ref, get)
			if len(key) != len(relationKey{}) || len(block) == 0 {
				return fmt.Errorf("malformed refund task directory")
			}
			cache.byTask[relationKey(key)] = block
			return nil
		})
	})
	if err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.preloaded.Store(cache)
	return size, nil
}

func (s *Store) taskBlock(tx *bolt.Tx, key relationKey, generation uint64) ([]byte, string) {
	if cached := s.preloaded.Load(); cached != nil && cached.generation == generation {
		return cached.byTask[key], "preloaded"
	}
	directory, blocks, ok := taskBuckets(tx, generation)
	if !ok {
		return nil, ""
	}
	return blockAt(directory.Get(key[:]), blocks.Get), "block"
}

// A block is a candidate superset, never a saved report. Any decoding or
// identity failure returns before mutating batches, allowing exact fallback.
func selectBlock(ctx context.Context, raw []byte, key relationKey, at time.Time, positions map[runKey]int, batches []ingest.Batch) (int, bool) {
	reader := flate.NewReader(bytes.NewReader(raw))
	var decoded bytes.Buffer
	// Most of the repeated run and lineage fields compress well. Reserve
	// space for common blocks while still enforcing an absolute decode cap.
	decoded.Grow(16 * min(len(raw), maxBlockBytes/16))
	size, err := decoded.ReadFrom(io.LimitReader(reader, maxBlockBytes+1))
	if reader.Close() != nil || err != nil || size > maxBlockBytes {
		return 0, false
	}
	type row struct {
		fact ingest.Observation
		pos  int
	}
	n := min(bytes.Count(decoded.Bytes(), []byte{'\n'}), maxBlockBytes/256)
	selected := make([]row, 0, n)
	graph := components{owners: make(map[relationKey]int, 2*n), parent: make([]int, 0, n)}
	for line := range bytes.Lines(decoded.Bytes()) {
		var fact ingest.Observation
		if ctx.Err() != nil || json.Unmarshal(line, &fact) != nil {
			return 0, false
		}
		var run runKey
		digest, ok := strings.CutPrefix(fact.SourceRunID, evidence.HashPrefix)
		if !ok || len(digest) != hex.EncodedLen(len(run)) {
			return 0, false
		}
		if _, err := hex.Decode(run[:], []byte(digest)); err != nil {
			return 0, false
		}
		pos, visible := positions[run]
		if !visible || (fact.ObservedAt != nil && fact.ObservedAt.After(at)) {
			continue
		}
		refs, err := relationships(fact)
		if err != nil || len(refs) == 0 {
			return 0, false
		}
		graph.add(refs)
		selected = append(selected, row{fact, pos})
	}
	first, found := graph.owners[key]
	if !found {
		return 0, false
	}
	root, count := graph.root(first), 0
	for i, item := range selected {
		if graph.root(i) == root {
			batches[item.pos].Observations = append(batches[item.pos].Observations, item.fact)
			count++
		}
	}
	return count, true
}
