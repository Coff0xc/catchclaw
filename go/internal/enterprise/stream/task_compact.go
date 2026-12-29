package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"

	bolt "go.etcd.io/bbolt"
)

// This optional layout stores one bounded, contiguous task directory. Segment
// digests are interned and the fixed-width rows remain in task-key order.
var (
	compactTaskBucket = []byte("refund-task-compact/v1")
	compactTaskData   = []byte("references")
	compactTaskState  = []byte("state")
	// The v2 seal lives in the existing small metadata tree, away from
	// the immutable overflow pages containing the compact references.
	compactDirectorySealKey = []byte("refund-task-compact-seal/v2")
	errCompactLimit         = errors.New("compact task directory exceeds its reference limit")
)

const (
	maxCompactTasks = 32 << 10
	compactHeader   = 8
	compactRow      = sha256.Size + 2 + 8 + sha256.Size
	compactSealSize = 3*8 + 2*sha256.Size
)

type compactSeal struct {
	transaction int
	base        uint64
	through     uint64
	digest      [sha256.Size]byte
}

func (s compactSeal) encode() []byte {
	raw := make([]byte, 24, compactSealSize)
	binary.BigEndian.PutUint64(raw, uint64(s.transaction))
	binary.BigEndian.PutUint64(raw[8:], s.base)
	binary.BigEndian.PutUint64(raw[16:], s.through)
	raw = append(raw, s.digest[:]...)
	check := sha256.Sum256(raw)
	return append(raw, check[:]...)
}

func readCompactSeal(b *bolt.Bucket, token int, base, through uint64) (compactSeal, bool) {
	if b == nil {
		return compactSeal{}, false
	}
	return decodeCompactSeal(b, b.Get(compactTaskState), token, base, through)
}

func decodeCompactSeal(b *bolt.Bucket, raw []byte, token int, base, through uint64) (compactSeal, bool) {
	if b == nil || b.Sequence() != base || token <= 0 || through < base {
		return compactSeal{}, false
	}
	if len(raw) != compactSealSize || binary.BigEndian.Uint64(raw) != uint64(token) ||
		binary.BigEndian.Uint64(raw[8:]) != base || binary.BigEndian.Uint64(raw[16:]) != through {
		return compactSeal{}, false
	}
	check := sha256.Sum256(raw[:compactSealSize-sha256.Size])
	if !bytes.Equal(check[:], raw[compactSealSize-sha256.Size:]) {
		return compactSeal{}, false
	}
	return compactSeal{token, base, through, [sha256.Size]byte(raw[24 : 24+sha256.Size])}, true
}

// A present v2 key owns seal selection even if it is stale or malformed.
// Never let a damaged or replaced v2 seal revive an older v1 seal. A cursor
// distinguishes an absent key from an empty value or unexpected sub-bucket.
func compactDirectorySealRaw(tx *bolt.Tx, b *bolt.Bucket) ([]byte, bool) {
	if meta := tx.Bucket(metaBucket); meta != nil {
		key, raw := meta.Cursor().Seek(compactDirectorySealKey)
		if bytes.Equal(key, compactDirectorySealKey) {
			return raw, true
		}
	}
	if b == nil {
		return nil, false
	}
	return b.Get(compactTaskState), false
}

func readCompactDirectorySeal(tx *bolt.Tx, b *bolt.Bucket, token int, base, through uint64) (compactSeal, bool) {
	raw, _ := compactDirectorySealRaw(tx, b)
	return decodeCompactSeal(b, raw, token, base, through)
}

func writeCompactDirectorySeal(tx *bolt.Tx, seal compactSeal) error {
	return tx.Bucket(metaBucket).Put(compactDirectorySealKey, seal.encode())
}

func encodeCompactReferences(ctx context.Context, directory *bolt.Bucket) ([]byte, int, error) {
	var segments, rows []byte
	segmentIDs := make(map[[sha256.Size]byte]uint16)
	count := 0
	var prior relationKey
	err := directory.ForEach(func(key, ref []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if count == maxCompactTasks {
			return errCompactLimit
		}
		if len(key) != sha256.Size || len(ref) != sha256.Size && len(ref) != 2*sha256.Size+8 ||
			count > 0 && bytes.Compare(prior[:], key) >= 0 {
			return fmt.Errorf("malformed refund task reference")
		}
		id := [sha256.Size]byte(ref[:sha256.Size])
		ordinal, found := segmentIDs[id]
		if !found {
			ordinal = uint16(len(segmentIDs))
			segmentIDs[id] = ordinal
			segments = append(segments, id[:]...)
		}
		rows = append(rows, key...)
		rows = binary.BigEndian.AppendUint16(rows, ordinal)
		if len(ref) == sha256.Size {
			rows = binary.BigEndian.AppendUint64(rows, 0)
			rows = append(rows, id[:]...)
		} else {
			if binary.BigEndian.Uint32(ref[sha256.Size+4:]) == 0 {
				return fmt.Errorf("empty refund task reference range")
			}
			rows = append(rows, ref[sha256.Size:]...)
		}
		prior = relationKey(key)
		count++
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	raw := make([]byte, compactHeader, compactHeader+len(segments)+len(rows))
	binary.BigEndian.PutUint32(raw, uint32(count))
	binary.BigEndian.PutUint32(raw[4:], uint32(len(segmentIDs)))
	raw = append(raw, segments...)
	return append(raw, rows...), count, ctx.Err()
}

// A fresh index build derives each reference from the payload it writes.
// Maintenance of an existing index must instead verify the original blocks
// before publishing a compact copy. Keep these mmap views in the one
// maintenance transaction and checksum each segment only once.
func validateCompactTargets(ctx context.Context, directory, blocks *bolt.Bucket) error {
	verified := make(map[[sha256.Size]byte][]byte)
	return directory.ForEach(func(_, ref []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(ref) != sha256.Size && len(ref) != 2*sha256.Size+8 {
			return fmt.Errorf("invalid refund task reference target")
		}
		id := [sha256.Size]byte(ref[:sha256.Size])
		raw, found := verified[id]
		if !found {
			raw = blocks.Get(id[:])
			if len(raw) == 0 || len(raw) > 2*maxBlockBytes {
				return fmt.Errorf("missing or oversized refund task segment")
			}
			hash := sha256.New()
			for pos := 0; pos < len(raw); pos += 64 << 10 {
				if err := ctx.Err(); err != nil {
					return err
				}
				_, _ = hash.Write(raw[pos:min(pos+(64<<10), len(raw))])
			}
			if !bytes.Equal(hash.Sum(nil), id[:]) {
				return fmt.Errorf("damaged refund task segment")
			}
			verified[id] = raw
		}
		if len(ref) != sha256.Size && len(blockAt(ref, func([]byte) []byte { return raw })) == 0 {
			return fmt.Errorf("invalid refund task reference range or block digest")
		}
		return nil
	})
}

func writeCompactReferences(ctx context.Context, tx *bolt.Tx, base, through uint64, raw []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// A fresh build/repack supersedes both layouts. Publish the original
	// v1 data and seal together for old readers until the next feed carry.
	if meta := tx.Bucket(metaBucket); meta != nil {
		var err error
		if meta.Bucket(compactDirectorySealKey) != nil {
			// Explicit rebuilding replaces even a malformed optional seal.
			err = meta.DeleteBucket(compactDirectorySealKey)
		} else {
			err = meta.Delete(compactDirectorySealKey)
		}
		if err != nil {
			return err
		}
	}
	if tx.Bucket(compactTaskBucket) != nil {
		if err := tx.DeleteBucket(compactTaskBucket); err != nil {
			return err
		}
	}
	if raw == nil {
		return nil
	}
	b, err := tx.CreateBucket(compactTaskBucket)
	if err != nil {
		return err
	}
	if err := b.SetSequence(base); err != nil {
		return err
	}
	if err := b.Put(compactTaskData, raw); err != nil {
		return err
	}
	seal := compactSeal{tx.ID(), base, through, sha256.Sum256(raw)}
	return b.Put(compactTaskState, seal.encode())
}

// Carry the immutable directory only across a known feed commit that did not
// change its base. Older binaries and untracked maintenance cannot rebind it.
func carryCompactReferences(tx *bolt.Tx, previous *taskDelta) error {
	if previous == nil {
		return nil
	}
	b := tx.Bucket(compactTaskBucket)
	seal, ok := readCompactDirectorySeal(tx, b, tx.ID()-1, previous.base, previous.through)
	if !ok {
		return nil
	}
	current := loadDelta(tx, nil)
	if current == nil || current.base != seal.base {
		return nil
	}
	seal.transaction, seal.through = tx.ID(), current.through
	// Updating the old state key dirtied its two-entry overflow leaf,
	// serializing the entire reference value on every real commit.
	return writeCompactDirectorySeal(tx, seal)
}

type TaskDirectoryReport struct {
	Schema     string `json:"schema"`
	Generation uint64 `json:"generation"`
	Base       uint64 `json:"index_generation"`
	Tasks      int    `json:"tasks"`
	Bytes      int    `json:"reference_bytes"`
}

// RepackTaskDirectory builds just the optional compact references from an
// existing valid index. It does not rebuild the packed observations, recreate
// a missing tail, or invalidate an existing materialized checkpoint.
func (s *Store) RepackTaskDirectory(ctx context.Context) (TaskDirectoryReport, error) {
	report := TaskDirectoryReport{Schema: "catchclaw.refund-task-compact/v1"}
	err := s.updateFeed(func(tx *bolt.Tx, d *taskDelta) (bool, error) {
		if err := s.authorizeCheckpoint(tx); err != nil {
			return false, err
		}
		if d == nil || d.base != d.through && d.runs == nil || tx.Bucket(checkpointBucket) != nil {
			return false, fmt.Errorf("repacking requires a current task index and no materialized checkpoint")
		}
		raw, count, err := encodeCompactReferences(ctx, tx.Bucket(taskDirectory))
		if err != nil {
			return false, err
		}
		if err := validateCompactTargets(ctx, tx.Bucket(taskDirectory), tx.Bucket(taskBlocks)); err != nil {
			return false, err
		}
		report.Generation, report.Base, report.Tasks, report.Bytes = d.through, d.base, count, len(raw)
		return true, writeCompactReferences(ctx, tx, d.base, d.through, raw)
	})
	if err != nil {
		return TaskDirectoryReport{}, err
	}
	return report, nil
}

type compactReferenceSnapshot struct {
	seal     compactSeal
	segments []byte
	rows     []byte
}

func decodeCompactReferences(ctx context.Context, raw []byte, seal compactSeal) *compactReferenceSnapshot {
	if len(raw) < compactHeader || len(raw) > compactHeader+maxCompactTasks*(sha256.Size+compactRow) {
		return nil
	}
	count, n := int(binary.BigEndian.Uint32(raw)), int(binary.BigEndian.Uint32(raw[4:]))
	if count < 0 || count > maxCompactTasks || n < 0 || n > count || len(raw) != compactHeader+n*sha256.Size+count*compactRow || sha256.Sum256(raw) != seal.digest {
		return nil
	}
	// Own one contiguous buffer; never retain an mmap view across queries.
	data := bytes.Clone(raw[compactHeader:])
	segments, rows := data[:n*sha256.Size], data[n*sha256.Size:]
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			return nil
		}
		row := rows[i*compactRow:][:compactRow]
		ordinal := int(binary.BigEndian.Uint16(row[sha256.Size:]))
		if ordinal >= n || i > 0 && bytes.Compare(rows[(i-1)*compactRow:][:sha256.Size], row[:sha256.Size]) >= 0 {
			return nil
		}
		if binary.BigEndian.Uint32(row[sha256.Size+2+4:]) == 0 &&
			(binary.BigEndian.Uint32(row[sha256.Size+2:]) != 0 || !bytes.Equal(row[sha256.Size+2+8:], segments[ordinal*sha256.Size:][:sha256.Size])) {
			return nil
		}
	}
	return &compactReferenceSnapshot{seal, segments, rows}
}

type compactReferenceReads struct {
	mu     sync.Mutex
	cached atomic.Pointer[compactReferenceSnapshot]
}

func (r *compactReferenceReads) lookup(ctx context.Context, tx *bolt.Tx, delta *taskDelta, key relationKey, timing *QueryTiming) []byte {
	if tx.Writable() || ctx.Err() != nil {
		return nil
	}
	b := tx.Bucket(compactTaskBucket)
	seal, ok := readCompactDirectorySeal(tx, b, tx.ID(), delta.base, delta.through)
	if !ok {
		return nil
	}
	current, state := r.cached.Load(), "reuse"
	if current == nil || current.seal != seal {
		r.mu.Lock()
		defer r.mu.Unlock()
		if ctx.Err() != nil {
			return nil
		}
		current = r.cached.Load()
		if current == nil || current.seal != seal {
			state = "load"
			loaded := decodeCompactReferences(ctx, b.Get(compactTaskData), seal)
			if ctx.Err() != nil {
				return nil
			}
			// Memoize rejected snapshots too, without publishing partial data
			// or allowing an older transaction to displace a newer one.
			if loaded == nil {
				loaded = &compactReferenceSnapshot{seal: seal}
			}
			if current == nil || current.seal.transaction <= seal.transaction {
				r.cached.Store(loaded)
			}
			current = loaded
		}
	}
	if len(current.rows) == 0 {
		return nil
	}
	if timing != nil {
		timing.TaskCompactState = state
	}
	count := len(current.rows) / compactRow
	i := sort.Search(count, func(i int) bool {
		return bytes.Compare(current.rows[i*compactRow:][:sha256.Size], key[:]) >= 0
	})
	if i == count {
		return nil
	}
	row := current.rows[i*compactRow:][:compactRow]
	if !bytes.Equal(row[:sha256.Size], key[:]) {
		return nil
	}
	ordinal := int(binary.BigEndian.Uint16(row[sha256.Size:]))
	id := current.segments[ordinal*sha256.Size:][:sha256.Size]
	if binary.BigEndian.Uint32(row[sha256.Size+2+4:]) == 0 {
		return id
	}
	ref := make([]byte, 0, 2*sha256.Size+8)
	ref = append(ref, id...)
	return append(ref, row[sha256.Size+2:]...)
}
