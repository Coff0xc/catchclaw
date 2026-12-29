package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

var (
	packedBaseBucket    = []byte("refund-task-base-pack/v1")
	packedBaseDirectory = []byte("directory")
	packedBaseData      = []byte("segments")
)

const (
	maxPackedBaseBytes = 256 << 20
	basePackHeader     = 8 + sha256.Size
	basePackRow        = sha256.Size + 8
)

type TaskBaseReport struct {
	Schema          string `json:"schema"`
	Generation      uint64 `json:"generation"`
	Base            uint64 `json:"index_generation"`
	Tasks           int    `json:"tasks"`
	Segments        int    `json:"segments"`
	Bytes           int    `json:"packed_bytes"`
	DirectoryBytes  int    `json:"directory_bytes"`
	PayloadDigest   string `json:"payload_digest"`
	DirectoryDigest string `json:"directory_digest"`
	PreservedTail   bool   `json:"preserved_packed_tail"`
}

type basePackSegment struct {
	id           [sha256.Size]byte
	offset, size int
}

// RepackTaskBase adds an optional physically sequential copy of the existing
// compressed base segments. It does not rebuild any facts or task references.
// Every original segment and referenced range is checked before publication.
func (s *Store) RepackTaskBase(ctx context.Context) (TaskBaseReport, error) {
	report := TaskBaseReport{Schema: "catchclaw.refund-task-base-pack/v1"}
	err := s.updateFeed(func(tx *bolt.Tx, d *taskDelta) (bool, error) {
		if err := s.authorizeCheckpoint(tx); err != nil {
			return false, err
		}
		if d == nil || d.base != d.through && d.runs == nil || tx.Bucket(checkpointBucket) != nil {
			return false, fmt.Errorf("repacking requires a current task index and no materialized checkpoint")
		}
		index, data, tasks, err := encodePackedBase(ctx, tx.Bucket(taskDirectory), tx.Bucket(taskBlocks), maxPackedBaseBytes)
		if err != nil {
			return false, err
		}
		// Check the complete copied value independently of the source-order
		// digest used to construct the directory. Only maintenance does this.
		h := sha256.New()
		for pos := 0; pos < len(data); pos += 64 << 10 {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			_, _ = h.Write(data[pos:min(pos+(64<<10), len(data))])
		}
		if !bytes.Equal(h.Sum(nil), index[8:basePackHeader]) {
			return false, fmt.Errorf("refund packed base payload digest changed")
		}
		preserved, err := preserveBaseMaintenanceTail(ctx, tx, d)
		if err != nil {
			return false, err
		}
		report.Generation, report.Base, report.Tasks = d.through, d.base, tasks
		report.Segments = int(binary.BigEndian.Uint32(index))
		report.Bytes, report.DirectoryBytes = len(data), len(index)
		report.PayloadDigest = evidence.HashPrefix + hex.EncodeToString(index[8:basePackHeader])
		digest := sha256.Sum256(index)
		report.DirectoryDigest = evidence.HashPrefix + hex.EncodeToString(digest[:])
		report.PreservedTail = preserved
		return true, writePackedBase(ctx, tx, d, index, data)
	})
	if err != nil {
		return TaskBaseReport{}, err
	}
	return report, nil
}

// Create the one overflow value in deterministic first-task order. The small
// directory is sorted by original segment digest, so readers need only one
// contiguous payload and a bounded binary search. A shared segment is copied
// once even when many tasks reference it. The original buckets remain intact.
func encodePackedBase(ctx context.Context, directory, blocks *bolt.Bucket, budget int) ([]byte, []byte, int, error) {
	if directory == nil || blocks == nil || budget < 1 || budget > maxPackedBaseBytes {
		return nil, nil, 0, fmt.Errorf("invalid refund packed base limits")
	}
	seen := make(map[[sha256.Size]byte][]byte)
	var segments []basePackSegment
	tasks, size := 0, 0
	err := directory.ForEach(func(key, ref []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(key) != len(relationKey{}) || tasks >= maxCompactTasks ||
			len(ref) != sha256.Size && len(ref) != 2*sha256.Size+8 {
			return fmt.Errorf("malformed or oversized refund packed base task directory")
		}
		tasks++
		id := [sha256.Size]byte(ref[:sha256.Size])
		raw, found := seen[id]
		if !found {
			raw = blocks.Get(id[:])
			if len(raw) == 0 || len(raw) > 2*maxBlockBytes || len(raw) > budget-size {
				return fmt.Errorf("missing or oversized refund packed base segment")
			}
			h := sha256.New()
			for pos := 0; pos < len(raw); pos += 64 << 10 {
				if err := ctx.Err(); err != nil {
					return err
				}
				_, _ = h.Write(raw[pos:min(pos+(64<<10), len(raw))])
			}
			if !bytes.Equal(h.Sum(nil), id[:]) {
				return fmt.Errorf("damaged refund packed base segment")
			}
			seen[id] = raw
			segments = append(segments, basePackSegment{id, size, len(raw)})
			size += len(raw)
		}
		if len(ref) != sha256.Size && len(blockAt(ref, func([]byte) []byte { return raw })) == 0 {
			return fmt.Errorf("invalid refund packed base reference range or block digest")
		}
		return nil
	})
	if err != nil {
		return nil, nil, 0, err
	}
	if size == 0 {
		return nil, nil, 0, fmt.Errorf("refund packed base has no referenced segment")
	}
	// Stray or malformed original segments must not silently become part
	// of a verified physical layout. All referenced values were hashed above.
	if err := blocks.ForEach(func(id, raw []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(id) != sha256.Size || len(raw) == 0 || seen[[sha256.Size]byte(id)] == nil {
			return fmt.Errorf("unreferenced refund packed base segment")
		}
		return nil
	}); err != nil {
		return nil, nil, 0, err
	}
	data := make([]byte, 0, size)
	h := sha256.New()
	for _, segment := range segments {
		if err := ctx.Err(); err != nil {
			return nil, nil, 0, err
		}
		raw := seen[segment.id]
		data = append(data, raw...)
		_, _ = h.Write(raw)
	}
	if len(data) != size {
		return nil, nil, 0, fmt.Errorf("refund packed base size changed")
	}
	index := make([]byte, 8, basePackHeader+len(segments)*basePackRow)
	binary.BigEndian.PutUint32(index, uint32(len(segments)))
	binary.BigEndian.PutUint32(index[4:], uint32(size))
	index = h.Sum(index)
	slices.SortFunc(segments, func(a, b basePackSegment) int { return bytes.Compare(a.id[:], b.id[:]) })
	for _, segment := range segments {
		index = append(index, segment.id[:]...)
		index = binary.BigEndian.AppendUint32(index, uint32(segment.offset))
		index = binary.BigEndian.AppendUint32(index, uint32(segment.size))
	}
	return index, data, tasks, ctx.Err()
}

func writePackedBase(ctx context.Context, tx *bolt.Tx, d *taskDelta, index, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if tx.Bucket(packedBaseBucket) != nil {
		if err := tx.DeleteBucket(packedBaseBucket); err != nil {
			return err
		}
	}
	b, err := tx.CreateBucket(packedBaseBucket)
	if err != nil {
		return err
	}
	if err := b.SetSequence(d.base); err != nil {
		return err
	}
	if err := b.Put(packedBaseData, data); err != nil {
		return err
	}
	if err := b.Put(packedBaseDirectory, index); err != nil {
		return err
	}
	seal := compactSeal{tx.ID(), d.base, d.through, sha256.Sum256(index)}
	if err := b.Put(compactTaskState, seal.encode()); err != nil {
		return err
	}
	return ctx.Err()
}

// The base operation is deliberately ordered after optional tail packing.
// Preserve an exact, currently valid tail only after independently rebuilding
// its bounded copy from original observations in this same transaction.
func preserveBaseMaintenanceTail(ctx context.Context, tx *bolt.Tx, d *taskDelta) (bool, error) {
	b := tx.Bucket(packedTailBucket)
	seal, ok := readCompactSeal(b, tx.ID()-1, d.base, d.through)
	if !ok {
		return false, nil
	}
	raw := b.Get(packedTailData)
	verified, _, err := encodePackedTail(ctx, tx, d)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(raw, verified) || sha256.Sum256(raw) != seal.digest {
		return false, fmt.Errorf("damaged refund packed tail before base maintenance")
	}
	seal.transaction = tx.ID()
	return true, b.Put(compactTaskState, seal.encode())
}

// Only a snapshot with the exact current transaction and generation may use
// the optional physical copy. The selected compressed chunk is still hashed
// by blockAt using the original directory reference. The entire directory is
// checked on each lookup; the large payload is never scanned by a query.
func readPackedBaseBlock(ctx context.Context, tx *bolt.Tx, d *taskDelta, ref []byte) []byte {
	if tx.Writable() || ctx.Err() != nil || len(ref) != sha256.Size && len(ref) != 2*sha256.Size+8 {
		return nil
	}
	b := tx.Bucket(packedBaseBucket)
	seal, ok := readCompactSeal(b, tx.ID(), d.base, d.through)
	if !ok {
		return nil
	}
	index, data := b.Get(packedBaseDirectory), b.Get(packedBaseData)
	if len(index) < basePackHeader || len(index) > basePackHeader+maxCompactTasks*basePackRow ||
		len(data) == 0 || len(data) > maxPackedBaseBytes || sha256.Sum256(index) != seal.digest {
		return nil
	}
	count := int(binary.BigEndian.Uint32(index))
	if count <= 0 || count > maxCompactTasks || len(index) != basePackHeader+count*basePackRow ||
		int(binary.BigEndian.Uint32(index[4:])) != len(data) {
		return nil
	}
	id := ref[:sha256.Size]
	rows := index[basePackHeader:]
	i := sort.Search(count, func(i int) bool {
		return bytes.Compare(rows[i*basePackRow:][:sha256.Size], id) >= 0
	})
	if i == count {
		return nil
	}
	row := rows[i*basePackRow:][:basePackRow]
	if !bytes.Equal(row[:sha256.Size], id) {
		return nil
	}
	offset := uint64(binary.BigEndian.Uint32(row[sha256.Size:]))
	size := uint64(binary.BigEndian.Uint32(row[sha256.Size+4:]))
	if size == 0 || offset+size > uint64(len(data)) {
		return nil
	}
	return blockAt(ref, func([]byte) []byte { return data[offset : offset+size] })
}
