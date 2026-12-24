package stream

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"

	bolt "go.etcd.io/bbolt"
)

// Both index buckets retain their build generation. A reader without delta
// support will therefore always fall back after the first subsequent write.
var taskDeltaKey = []byte("refund-task-delta/v1")

// Keep the optional journal bounded even when an operator never rebuilds.
// Dropping its coverage switches back to the ordinary event index.
const maxDeltaKeys = 16 << 10

type taskDelta struct {
	base, through uint64
	digest        [sha256.Size]byte
	keys          map[relationKey]struct{}
	runs          []tailRun
}

// Every path from an old component into a new observation has a first edge
// shared by those two sets. Capture all such identities, including cross-task
// aliases, regardless of either time cutoff. The write transaction owns d.
func (d *taskDelta) add(refs []relationKey) {
	if d == nil || len(d.keys) > maxDeltaKeys {
		return
	}
	for _, ref := range refs {
		d.keys[ref] = struct{}{}
	}
}

func (d *taskDelta) touches(refs []relationKey) bool {
	if len(d.keys) == 0 {
		return false
	}
	for _, ref := range refs {
		if _, found := d.keys[ref]; found {
			return true
		}
	}
	return false
}

func (d *taskDelta) publish(tx *bolt.Tx) error {
	meta := tx.Bucket(metaBucket)
	if d == nil {
		return nil
	}
	if d.through == meta.Sequence() {
		// A redelivery does not change evidence, but bbolt still commits
		// a new transaction ID. Preserve an already verified run summary.
		if d.base != d.through && d.runs != nil {
			return d.publishTail(tx, d.digest)
		}
		return nil
	}
	if len(d.keys) > maxDeltaKeys {
		if err := meta.Delete(taskTailKey); err != nil {
			return err
		}
		return meta.Delete(taskDeltaKey)
	}
	keys := make([]relationKey, 0, len(d.keys))
	for key := range d.keys {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b relationKey) int { return bytes.Compare(a[:], b[:]) })
	raw := make([]byte, 16, 16+(len(keys)+1)*sha256.Size)
	binary.BigEndian.PutUint64(raw, d.base)
	binary.BigEndian.PutUint64(raw[8:], meta.Sequence())
	for _, key := range keys {
		raw = append(raw, key[:]...)
	}
	digest := sha256.Sum256(raw)
	if err := d.publishTail(tx, digest); err != nil {
		return err
	}
	return meta.Put(taskDeltaKey, append(raw, digest[:]...))
}

// Never bootstrap a missing interval from later writes. A legacy writer or
// damaged journal disables reuse until BuildTaskIndex succeeds. Writers pass
// nil for cached to avoid changing any reader's immutable snapshot.
func loadDelta(tx *bolt.Tx, cached *taskDelta) *taskDelta {
	dir, blocks := tx.Bucket(taskDirectory), tx.Bucket(taskBlocks)
	if dir == nil || blocks == nil || dir.Sequence() != blocks.Sequence() {
		return nil
	}
	meta := tx.Bucket(metaBucket)
	base, through := dir.Sequence(), meta.Sequence()
	if base == through {
		if cached != nil && cached.base == base && cached.through == through {
			return cached
		}
		return &taskDelta{base: base, through: through, keys: make(map[relationKey]struct{})}
	}
	raw := meta.Get(taskDeltaKey)
	const overhead = 16 + sha256.Size
	if base > through || len(raw) < overhead || len(raw) > overhead+maxDeltaKeys*sha256.Size ||
		(len(raw)-overhead)%sha256.Size != 0 || binary.BigEndian.Uint64(raw) != base ||
		binary.BigEndian.Uint64(raw[8:]) != through {
		return nil
	}
	end := len(raw) - sha256.Size
	digest := sha256.Sum256(raw[:end])
	if !bytes.Equal(raw[end:], digest[:]) {
		return nil
	}
	if cached != nil && cached.base == base && cached.through == through && cached.digest == digest {
		return cached
	}
	d := &taskDelta{base: base, through: through, digest: digest, keys: make(map[relationKey]struct{}, (end-16)/sha256.Size)}
	for i := 16; i < end; i += sha256.Size {
		if i > 16 && bytes.Compare(raw[i-sha256.Size:i], raw[i:i+sha256.Size]) >= 0 {
			return nil
		}
		d.keys[relationKey(raw[i:i+sha256.Size])] = struct{}{}
	}
	return d
}

func (s *Store) currentDelta(tx *bolt.Tx) *taskDelta {
	cached := s.delta.Load()
	d := loadDelta(tx, cached)
	if d != nil && d != cached {
		s.delta.Store(d)
	}
	return d
}
