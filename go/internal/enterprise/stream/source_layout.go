package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

var sourceHeaderLayoutKey = []byte("refund-source-header-layout/v1")

const (
	maxBufferedHeaders     = 8192
	sourceHeaderMarkerSize = 8 + 8 + 4 + 2*sha256.Size
)

type SourceHeaderLayoutReport struct {
	Schema           string `json:"schema"`
	Generation       uint64 `json:"generation"`
	Base             uint64 `json:"index_generation"`
	Runs             int    `json:"source_headers"`
	Clocks           int    `json:"clock_entries"`
	Bytes            int    `json:"header_bytes"`
	Digest           string `json:"ordered_header_digest"`
	PreservedCompact bool   `json:"preserved_compact_directory"`
	PreservedTail    bool   `json:"preserved_packed_tail"`
	PreservedBase    bool   `json:"preserved_packed_base"`
}

type sourceHeaderProof struct {
	Rows     [2]int
	Sequence [2]uint64
	Bytes    int
	Digest   [sha256.Size]byte
}

// RepackSourceHeaders physically rebuilds the two original header trees.
// It never creates a covering source mirror. The marker can only influence
// lookup order, and every query still checks the original header and clock.
func (s *Store) RepackSourceHeaders(ctx context.Context) (SourceHeaderLayoutReport, error) {
	report := SourceHeaderLayoutReport{Schema: "catchclaw.refund-source-header-layout/v1"}
	err := s.updateFeed(func(tx *bolt.Tx, d *taskDelta) (bool, error) {
		if err := s.authorizeCheckpoint(tx); err != nil {
			return false, err
		}
		if d == nil || d.base != d.through && d.runs == nil || tx.Bucket(checkpointBucket) != nil {
			return false, fmt.Errorf("repacking requires a current task index and no materialized checkpoint")
		}
		before, err := proveSourceHeaders(ctx, tx)
		if err != nil {
			return false, err
		}
		if err := s.verifySourceHeaders(ctx, tx, d.through, before); err != nil {
			return false, err
		}
		seals, err := verifySourceMaintenanceLayouts(ctx, tx, d)
		if err != nil {
			return false, err
		}
		for _, name := range [][]byte{runsBucket, timeBucket} {
			if err := repackSourceBucket(ctx, tx, name); err != nil {
				return false, err
			}
		}
		after, err := proveSourceHeaders(ctx, tx)
		if err != nil {
			return false, err
		}
		if after != before {
			return false, fmt.Errorf("refund source header contents changed")
		}
		if err := s.verifySourceHeaders(ctx, tx, d.through, after); err != nil {
			return false, err
		}
		if err := seals.rebind(ctx, tx); err != nil {
			return false, err
		}
		report.Generation, report.Base = d.through, d.base
		report.Runs, report.Clocks, report.Bytes = after.Rows[0], after.Rows[1], after.Bytes
		report.Digest = evidence.HashPrefix + hex.EncodeToString(after.Digest[:])
		report.PreservedCompact, report.PreservedTail, report.PreservedBase = seals.compact != nil, seals.tail != nil, seals.base != nil
		if err := tx.Bucket(metaBucket).Put(sourceHeaderLayoutKey, encodeSourceHeaderMarker(tx.ID(), d.through, after)); err != nil {
			return false, err
		}
		return true, ctx.Err()
	})
	if err != nil {
		return SourceHeaderLayoutReport{}, err
	}
	return report, nil
}

// Independently commit length-framed original keys, values, bucket names,
// insertion-independent cursor order, counts and sequences before and after
// rebuilding. Bound this maintenance even if a local input is inconsistent.
func proveSourceHeaders(ctx context.Context, tx *bolt.Tx) (sourceHeaderProof, error) {
	var proof sourceHeaderProof
	h := sha256.New()
	field := func(raw []byte) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(raw)))
		_, _ = h.Write(size[:])
		_, _ = h.Write(raw)
	}
	for i, name := range [][]byte{runsBucket, timeBucket} {
		b := tx.Bucket(name)
		if b == nil {
			return sourceHeaderProof{}, fmt.Errorf("missing refund source headers")
		}
		proof.Sequence[i] = b.Sequence()
		field(name)
		var sequence [8]byte
		binary.BigEndian.PutUint64(sequence[:], proof.Sequence[i])
		field(sequence[:])
		keySize := len(runKey{})
		if i == 1 {
			keySize += len([12]byte{})
		}
		budget := maxCatalogBytes
		err := b.ForEach(func(k, v []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if len(k) != keySize || v == nil || proof.Rows[i] >= maxBufferedHeaders || len(k)+len(v) > budget {
				return fmt.Errorf("malformed or oversized refund source header tree")
			}
			proof.Rows[i]++
			n := len(k) + len(v)
			budget -= n
			proof.Bytes += n
			field(k)
			field(v)
			return nil
		})
		if err != nil {
			return sourceHeaderProof{}, err
		}
	}
	copy(proof.Digest[:], h.Sum(nil))
	return proof, ctx.Err()
}

func (s *Store) verifySourceHeaders(ctx context.Context, tx *bolt.Tx, generation uint64, proof sourceHeaderProof) error {
	var end [12]byte
	for i := range end {
		end[i] = 0xff
	}
	all, err := s.readVisibleRuns(ctx, tx, generation, end)
	if err != nil {
		return err
	}
	if proof.Rows[0] == 0 || proof.Rows[0] != proof.Rows[1] ||
		uint64(proof.Rows[0]) > generation || len(all.positions) != proof.Rows[0] || len(all.batches) != proof.Rows[1] {
		return fmt.Errorf("refund clock and original source headers differ")
	}
	return ctx.Err()
}

type sourceMaintenanceSeals struct {
	compact *compactSeal
	tail    *compactSeal
	base    *compactSeal
}

// Never promote a stale physical layout. A malformed optional seal or a
// same-transaction generation/sequence mismatch fails maintenance closed.
func sourceMaintenanceSeal(tx *bolt.Tx, name []byte, d *taskDelta) (*compactSeal, error) {
	b := tx.Bucket(name)
	var raw []byte
	if bytes.Equal(name, compactTaskBucket) {
		var separated bool
		raw, separated = compactDirectorySealRaw(tx, b)
		if b == nil && !separated {
			return nil, nil
		}
	} else {
		if b == nil {
			return nil, nil
		}
		raw = b.Get(compactTaskState)
	}
	if len(raw) != compactSealSize {
		return nil, fmt.Errorf("malformed refund optional layout seal")
	}
	check := sha256.Sum256(raw[:compactSealSize-sha256.Size])
	if !bytes.Equal(check[:], raw[compactSealSize-sha256.Size:]) {
		return nil, fmt.Errorf("damaged refund optional layout seal")
	}
	token, previous := binary.BigEndian.Uint64(raw), uint64(tx.ID()-1)
	if token == 0 || token > previous {
		return nil, fmt.Errorf("invalid refund optional layout transaction")
	}
	if token < previous {
		return nil, nil
	}
	seal, ok := decodeCompactSeal(b, raw, tx.ID()-1, d.base, d.through)
	if !ok {
		return nil, fmt.Errorf("refund optional layout generation changed")
	}
	return &seal, nil
}

// The source rewrite advances the transaction ID without changing any
// task references, segments or original facts. Rebind only current,
// independently revalidated physical copies. Complete segment/tail reads
// are confined to this explicit bounded maintenance action.
func verifySourceMaintenanceLayouts(ctx context.Context, tx *bolt.Tx, d *taskDelta) (sourceMaintenanceSeals, error) {
	var seals sourceMaintenanceSeals
	var err error
	if seals.compact, err = sourceMaintenanceSeal(tx, compactTaskBucket, d); err != nil {
		return sourceMaintenanceSeals{}, err
	}
	if seals.tail, err = sourceMaintenanceSeal(tx, packedTailBucket, d); err != nil {
		return sourceMaintenanceSeals{}, err
	}
	if seals.base, err = sourceMaintenanceSeal(tx, packedBaseBucket, d); err != nil {
		return sourceMaintenanceSeals{}, err
	}
	directory, blocks := tx.Bucket(taskDirectory), tx.Bucket(taskBlocks)
	if seals.base != nil {
		index, data, _, err := encodePackedBase(ctx, directory, blocks, maxPackedBaseBytes)
		if err != nil {
			return sourceMaintenanceSeals{}, err
		}
		b := tx.Bucket(packedBaseBucket)
		if sha256.Sum256(index) != seals.base.digest || !bytes.Equal(index, b.Get(packedBaseDirectory)) ||
			!bytes.Equal(data, b.Get(packedBaseData)) {
			return sourceMaintenanceSeals{}, fmt.Errorf("refund packed base differs from independently checked original segments")
		}
	}
	if seals.compact != nil {
		raw, _, err := encodeCompactReferences(ctx, directory)
		if err != nil {
			return sourceMaintenanceSeals{}, err
		}
		if sha256.Sum256(raw) != seals.compact.digest || !bytes.Equal(raw, tx.Bucket(compactTaskBucket).Get(compactTaskData)) {
			return sourceMaintenanceSeals{}, fmt.Errorf("refund compact directory differs from original references")
		}
		// Preparing the base above already independently hashed every original
		// segment and referenced range, including all compact reference targets.
		if seals.base == nil {
			if err := validateCompactTargets(ctx, directory, blocks); err != nil {
				return sourceMaintenanceSeals{}, err
			}
		}
	}
	if len(d.runs) > 0 || seals.tail != nil {
		raw, _, err := encodePackedTail(ctx, tx, d)
		if err != nil {
			return sourceMaintenanceSeals{}, err
		}
		if seals.tail != nil && (sha256.Sum256(raw) != seals.tail.digest ||
			!bytes.Equal(raw, tx.Bucket(packedTailBucket).Get(packedTailData))) {
			return sourceMaintenanceSeals{}, fmt.Errorf("refund packed tail differs from independently checked original facts")
		}
	}
	return seals, ctx.Err()
}

func (s sourceMaintenanceSeals) rebind(ctx context.Context, tx *bolt.Tx) error {
	for _, item := range []struct {
		bucket []byte
		seal   *compactSeal
	}{
		{compactTaskBucket, s.compact},
		{packedTailBucket, s.tail},
		{packedBaseBucket, s.base},
	} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if item.seal == nil {
			continue
		}
		seal := *item.seal
		seal.transaction = tx.ID()
		var err error
		if bytes.Equal(item.bucket, compactTaskBucket) {
			err = writeCompactDirectorySeal(tx, seal)
		} else {
			err = tx.Bucket(item.bucket).Put(compactTaskState, seal.encode())
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func encodeSourceHeaderMarker(transaction int, generation uint64, proof sourceHeaderProof) []byte {
	raw := make([]byte, 20, sourceHeaderMarkerSize)
	binary.BigEndian.PutUint64(raw, uint64(transaction))
	binary.BigEndian.PutUint64(raw[8:], generation)
	binary.BigEndian.PutUint32(raw[16:], uint32(proof.Rows[0]))
	raw = append(raw, proof.Digest[:]...)
	check := sha256.Sum256(raw)
	return append(raw, check[:]...)
}

// A marker is only a bounded density hint. Exact original clock traversal,
// source validation and error order remain authoritative even if an operator
// has damaged or replaced this optional marker.
func sourceHeaderLayoutCount(tx *bolt.Tx, generation uint64) (int, bool) {
	if tx.Writable() || tx.Bucket(metaBucket) == nil {
		return 0, false
	}
	raw := tx.Bucket(metaBucket).Get(sourceHeaderLayoutKey)
	if len(raw) != sourceHeaderMarkerSize || binary.BigEndian.Uint64(raw) != uint64(tx.ID()) ||
		binary.BigEndian.Uint64(raw[8:]) != generation {
		return 0, false
	}
	check := sha256.Sum256(raw[:sourceHeaderMarkerSize-sha256.Size])
	if !bytes.Equal(check[:], raw[sourceHeaderMarkerSize-sha256.Size:]) {
		return 0, false
	}
	count := int(binary.BigEndian.Uint32(raw[16:]))
	if count < 128 || count > maxBufferedHeaders || uint64(count) > generation {
		return 0, false
	}
	return count, true
}
