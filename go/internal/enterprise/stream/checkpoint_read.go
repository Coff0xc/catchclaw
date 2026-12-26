package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	bolt "go.etcd.io/bbolt"
)

type checkpointPart struct {
	mu    sync.Mutex
	valid bool
}

type checkpointCache struct {
	catalog  checkpointCatalog
	digest   [sha256.Size]byte
	parts    []checkpointPart
	coverage checkpointPart
}

func (c *checkpointCatalog) valid(s *Store, tx *bolt.Tx, generation uint64, at, known time.Time) bool {
	if c.Schema != checkpointSchema || c.PageSchema != firstPageSchema || c.ReportSchema != verification.BehaviorReportSchema ||
		c.Rules != verification.BehaviorRuleRevision || c.Scope != s.scope || c.TenantID != s.policy.TenantID || c.Region != s.policy.Region ||
		c.Policy != s.identity || c.Generation != generation || c.Transaction != tx.ID() || !c.At.Equal(at) || !c.KnownAt.Equal(known) ||
		c.Tasks < 0 || c.Tasks > maxCheckpointTasks || len(c.Sources) > maxCheckpointTasks || len(c.Segments) > c.Tasks {
		return false
	}
	var count, size int
	for i, part := range c.Segments {
		if part.Count < 1 || part.Bytes > pageSegmentLimit || part.Count > part.Bytes/pageEntrySize ||
			(i > 0 && bytes.Compare(c.Segments[i-1].Last[:], part.Last[:]) >= 0) {
			return false
		}
		count += part.Count
		size += part.Bytes
		if count > maxCheckpointTasks || size > maxCheckpointBytes {
			return false
		}
	}
	return count == c.Tasks && size == c.Bytes
}

// Check scope, policy, cutoffs and transaction before touching a segment.
func (s *Store) currentCheckpoint(tx *bolt.Tx, b *bolt.Bucket, generation uint64, at, known time.Time) *checkpointCache {
	raw := b.Get(checkpointHeader)
	if len(raw) < sha256.Size || len(raw) > maxCatalogBytes {
		return nil
	}
	digest := sha256.Sum256(raw[sha256.Size:])
	if !bytes.Equal(digest[:], raw[:sha256.Size]) {
		return nil
	}
	s.checkpointMu.Lock()
	defer s.checkpointMu.Unlock()
	if cache := s.checkpoint; cache != nil && cache.digest == digest && cache.catalog.valid(s, tx, generation, at, known) {
		return cache
	}
	var c checkpointCatalog
	if json.Unmarshal(raw[sha256.Size:], &c) != nil || !c.valid(s, tx, generation, at, known) {
		return nil
	}
	cache := &checkpointCache{catalog: c, digest: digest, parts: make([]checkpointPart, len(c.Segments))}
	s.checkpoint = cache
	return cache
}

// Proof work can overlap segment checks by other readers of the same
// transaction. Never publish a page before its proof completes, nor reuse
// the proof after a commit.
func (s *Store) verifyCheckpoint(ctx context.Context, tx *bolt.Tx, c *checkpointCache) (bool, error) {
	c.coverage.mu.Lock()
	defer c.coverage.mu.Unlock()
	if !c.coverage.valid {
		_, coverage, err := s.checkpointCoverage(ctx, tx, c.catalog.Generation, c.catalog.At, c.catalog.KnownAt)
		if err != nil {
			return false, err
		}
		c.coverage.valid = coverage == c.catalog.Coverage
	}
	return c.coverage.valid, ctx.Err()
}

// PrepareCheckpoint verifies only the source headers and coverage of an
// explicitly chosen checkpoint. A long-lived reader can do this at startup.
// True certifies this read transaction only, never a future page or query.
// No task IDs are accepted. Payload segments remain unread until requested.
func (s *Store) PrepareCheckpoint(ctx context.Context, at, known time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if known.IsZero() {
		known = at
	}
	var ready bool
	err := s.db.View(func(tx *bolt.Tx) error {
		if err := s.authorizeCheckpoint(tx); err != nil {
			return err
		}
		meta, b := tx.Bucket(metaBucket), tx.Bucket(checkpointBucket)
		if b == nil || b.Sequence() != meta.Sequence() {
			return nil
		}
		c := s.currentCheckpoint(tx, b, meta.Sequence(), at, known)
		if c == nil {
			return nil
		}
		var err error
		ready, err = s.verifyCheckpoint(ctx, tx, c)
		return err
	})
	return ready && err == nil, err
}

// Read only a segment containing the requested task. The cache owns the
// catalog and validation state, never the database's mapped payload.
func (c *checkpointCache) segment(ctx context.Context, b *bolt.Bucket, index int) []byte {
	segment := c.catalog.Segments[index]
	state := &c.parts[index]
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.valid {
		return b.Get(segment.Hash[:])
	}
	if ctx.Err() != nil {
		return nil
	}
	raw := b.Get(segment.Hash[:])
	if len(raw) != segment.Bytes || sha256.Sum256(raw) != segment.Hash {
		return nil
	}
	state.valid = true
	return raw
}

// CheckpointPage opts in to exact-checkpoint page lookup. Any miss, stale
// input or invalid derived data delegates to the ordinary current query.
// Full replay and forced event reads never consume a projected page.
func (s *Store) CheckpointPage(ctx context.Context, task string, at, known time.Time, options QueryOptions) (Page, error) {
	if err := ctx.Err(); err != nil {
		return Page{}, err
	}
	if known.IsZero() {
		known = at
	}
	if !options.EventOnly && !options.CompareFull {
		var result Page
		var hit bool
		start := time.Now()
		err := s.db.View(func(tx *bolt.Tx) error {
			if err := s.authorizeCheckpoint(tx); err != nil {
				return err
			}
			meta, b := tx.Bucket(metaBucket), tx.Bucket(checkpointBucket)
			if b == nil || b.Sequence() != meta.Sequence() {
				return nil
			}
			cache := s.currentCheckpoint(tx, b, meta.Sequence(), at, known)
			if cache == nil {
				return nil
			}
			read := time.Now()
			key := relation('t', task)
			i, _ := slices.BinarySearchFunc(cache.catalog.Segments, key, func(part pageSegment, key relationKey) int { return bytes.Compare(part.Last[:], key[:]) })
			if i == len(cache.catalog.Segments) {
				return nil
			}
			raw := cache.segment(ctx, b, i)
			result, hit = cache.catalog.lookup(raw, cache.catalog.Segments[i], key, task)
			if !hit {
				return ctx.Err()
			}
			elapsed := time.Since(read)
			var err error
			hit, err = s.verifyCheckpoint(ctx, tx, cache)
			if err != nil {
				return err
			}
			if hit && options.Timing != nil {
				*options.Timing = QueryTiming{Path: "checkpoint", Sources: time.Since(start) - elapsed, Relationships: elapsed}
			}
			return ctx.Err()
		})
		if err != nil {
			return Page{}, err
		}
		if hit {
			return result, nil
		}
	}
	snapshot, err := s.QueryWithOptions(ctx, task, at, known, options)
	if err != nil {
		return Page{}, err
	}
	return snapshot.FirstPage()
}
