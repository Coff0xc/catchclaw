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
		delta := s.currentDelta(tx)
		if delta == nil {
			return fmt.Errorf("no task index for the current refund generation")
		}
		cache.generation = delta.base
		directory, blocks := tx.Bucket(taskDirectory), tx.Bucket(taskBlocks)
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

type taskCandidate struct {
	reuse     bool
	raw       []byte
	method    string
	delta     *taskDelta
	directory time.Duration
	payload   time.Duration
}

func (s *Store) taskBlock(ctx context.Context, tx *bolt.Tx, key relationKey, readSegments bool) taskCandidate {
	return s.timedTaskBlock(ctx, tx, key, readSegments, nil)
}

func (s *Store) timedTaskBlock(ctx context.Context, tx *bolt.Tx, key relationKey, readSegments bool, timing *QueryTiming) taskCandidate {
	start := timing.start()
	delta := s.currentDelta(tx)
	directoryStart := timing.start()
	if delta == nil {
		return taskCandidate{}
	}
	if cached := s.preloaded.Load(); cached != nil && cached.generation == delta.base {
		return taskCandidate{raw: cached.byTask[key], method: "preloaded", delta: delta}
	}
	directory, blocks := tx.Bucket(taskDirectory), tx.Bucket(taskBlocks)
	if readSegments {
		candidate := taskCandidate{method: "segment", delta: delta}
		candidate.raw, candidate.directory, candidate.payload = s.segments.read(ctx, directory, blocks, key)
		return candidate
	}
	ref := s.compact.lookup(ctx, tx, delta, key, timing)
	if ref == nil {
		ref = directory.Get(key[:])
	}
	payload := timing.start()
	raw := readPackedBaseBlock(ctx, tx, delta, ref)
	if len(raw) != 0 {
		if timing != nil {
			timing.TaskBasePackState = "read"
		}
	} else {
		raw = blockAt(ref, blocks.Get)
	}
	if timing != nil {
		timing.TaskDirectory = payload.Sub(start)
		timing.TaskDelta = directoryStart.Sub(start)
		timing.TaskLookup = payload.Sub(directoryStart)
		timing.TaskPayload = time.Since(payload)
	}
	return taskCandidate{raw: raw, method: "block", delta: delta}
}

type candidateRow struct {
	fact ingest.Observation
	pos  int
	// Only rows touching a journaled identity need exact overlap checks.
	overlap []byte
}

// No selected rows are published until the block and all overlapping
// evidence have been checked. Failure leaves the original event path intact.
func (candidate *taskCandidate) selectBlock(ctx context.Context, tx *bolt.Tx, key relationKey, at time.Time, visible *runSnapshot, batches []ingest.Batch, timing *QueryTiming) (int, bool) {
	start := timing.start()
	positions := visible.positions
	raw := candidate.raw
	reader := flate.NewReader(bytes.NewReader(raw))
	var decoded bytes.Buffer
	// Most of the repeated run and lineage fields compress well. Reserve
	// space for common blocks while still enforcing an absolute decode cap.
	decoded.Grow(16 * min(len(raw), maxBlockBytes/16))
	size, err := decoded.ReadFrom(io.LimitReader(reader, maxBlockBytes+1))
	closeErr := reader.Close()
	rowsStart := timing.start()
	if timing != nil {
		timing.TaskInflate = rowsStart.Sub(start)
	}
	if closeErr != nil || err != nil || size > maxBlockBytes {
		return 0, false
	}
	n := min(bytes.Count(decoded.Bytes(), []byte{'\n'}), maxBlockBytes/256)
	selected := make([]candidateRow, 0, n)
	changed := false
	graph := components{owners: make(map[relationKey]int, 2*n), parent: make([]int, 0, n)}
	var fields relationFields
	var relationScratch [relationCapacity]relationKey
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
		refs, _, err := linksInto(fact, &fields, relationScratch[:0])
		if err != nil || len(refs) == 0 {
			return 0, false
		}
		var overlap []byte
		if candidate.delta.touches(refs) {
			changed = true
			overlap = bytes.TrimSuffix(line, []byte{'\n'})
		}
		pos, visible := positions[run]
		if !visible || (fact.ObservedAt != nil && fact.ObservedAt.After(at)) {
			continue
		}
		graph.add(refs)
		selected = append(selected, candidateRow{fact, pos, overlap})
	}
	if timing != nil {
		timing.TaskRows = time.Since(rowsStart)
	}
	first, found := graph.owners[key]
	if !found {
		return 0, false
	}
	root := graph.root(first)
	rows := selected[:0]
	for i, item := range selected {
		if graph.root(i) == root {
			rows = append(rows, item)
		}
	}
	if changed {
		extendStart := timing.start()
		extended, ok := candidate.delta.readTail(ctx, tx, visible, at, &graph, root, rows, timing, candidate.reuse)
		candidate.method = "tail"
		if !ok {
			candidate.method = "delta"
			extended, ok = candidate.delta.extend(ctx, tx, positions, at, &graph, root, rows)
		}
		if timing != nil {
			timing.TaskExtend = time.Since(extendStart)
		}
		if !ok {
			return 0, false
		}
		rows = extended
	}
	for _, item := range rows {
		batches[item.pos].Observations = append(batches[item.pos].Observations, item.fact)
	}
	return len(rows), true
}
