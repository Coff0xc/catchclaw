package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Keep only bounded directory references and recent whole-segment checksums.
// The database owns every payload. No mmap reference outlives the transaction.
type segmentReads struct {
	mu      sync.Mutex
	scan    sync.Mutex
	catalog *taskCache
	slots   [256]struct {
		mu     sync.Mutex
		digest [sha256.Size]byte
	}
}

func (s *segmentReads) references(ctx context.Context, directory *bolt.Bucket) map[relationKey][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.catalog != nil && s.catalog.generation == directory.Sequence() {
		return s.catalog.byTask
	}
	catalog := &taskCache{generation: directory.Sequence(), byTask: make(map[relationKey][]byte)}
	cursor := directory.Cursor()
	for k, ref := cursor.First(); k != nil; k, ref = cursor.Next() {
		if ctx.Err() != nil {
			return nil
		}
		if len(catalog.byTask) >= 32<<10 || len(k) != len(relationKey{}) || len(ref) > 2*sha256.Size+8 {
			catalog.byTask = nil
			break
		}
		catalog.byTask[relationKey(k)] = bytes.Clone(ref)
	}
	s.catalog = catalog
	return catalog.byTask
}

func (s *segmentReads) read(ctx context.Context, directory, blocks *bolt.Bucket, key relationKey) ([]byte, time.Duration, time.Duration) {
	start := time.Now()
	catalog := s.references(ctx, directory)
	if ctx.Err() != nil {
		return nil, time.Since(start), 0
	}
	ref := catalog[key]
	if catalog == nil {
		ref = directory.Get(key[:])
	}
	payload := time.Now()
	raw := blockAt(ref, func(id []byte) []byte {
		slot := &s.slots[id[0]]
		slot.mu.Lock()
		defer slot.mu.Unlock()
		digest := [sha256.Size]byte(id)
		if slot.digest == digest {
			return blocks.Get(id)
		}
		// On rotating media parallel first scans cause competing seeks.
		// Already verified segments do not wait for another segment's scan.
		s.scan.Lock()
		defer s.scan.Unlock()
		if ctx.Err() != nil {
			return nil
		}
		raw := blocks.Get(id)
		h := sha256.New()
		for offset := 0; offset < len(raw); offset += 64 << 10 {
			if ctx.Err() != nil {
				return nil
			}
			_, _ = h.Write(raw[offset:min(offset+(64<<10), len(raw))])
		}
		if !bytes.Equal(h.Sum(nil), id) {
			return nil
		}
		slot.digest = digest
		return raw
	})
	return raw, payload.Sub(start), time.Since(payload)
}
