package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

var (
	packedTailBucket = []byte("refund-task-tail-pack/v1")
	packedTailData   = []byte("rows")
)

const (
	tailPackHeader    = sha256.Size + 4
	tailPackRunHeader = 2*sha256.Size + 8
	tailPackRowHeader = 8 + 4
	maxTailPackBytes  = tailPackHeader + maxTailRuns*tailPackRunHeader + maxOverlapFacts*tailPackRowHeader + maxBlockBytes
)

type TaskTailReport struct {
	Schema     string `json:"schema"`
	Generation uint64 `json:"generation"`
	Base       uint64 `json:"index_generation"`
	Runs       int    `json:"runs"`
	Facts      int    `json:"facts"`
	Bytes      int    `json:"packed_bytes"`
}

// RepackTaskTail adds a bounded sequential copy of the authenticated tail at
// the existing index and source generation. Ordinary writes invalidate this
// optional layout. Original fact, run, relationship and checkpoint records
// remain authoritative; no index rebuild or shared read preparation occurs.
func (s *Store) RepackTaskTail(ctx context.Context) (TaskTailReport, error) {
	report := TaskTailReport{Schema: "catchclaw.refund-task-tail-pack/v1"}
	err := s.updateFeed(func(tx *bolt.Tx, d *taskDelta) (bool, error) {
		if err := s.authorizeCheckpoint(tx); err != nil {
			return false, err
		}
		if d == nil || d.base == d.through || len(d.runs) == 0 || tx.Bucket(checkpointBucket) != nil {
			return false, fmt.Errorf("repacking requires a verified task tail and no materialized checkpoint")
		}
		raw, count, err := encodePackedTail(ctx, tx, d)
		if err != nil {
			return false, err
		}
		report.Generation, report.Base, report.Runs, report.Facts, report.Bytes = d.through, d.base, len(d.runs), count, len(raw)
		return true, writePackedTail(ctx, tx, d, raw)
	})
	if err != nil {
		return TaskTailReport{}, err
	}
	return report, nil
}

// Store original byte order and row identity suffixes for every summarized
// run. The same raw bytes authenticated by the existing run hash are copied
// verbatim; framing makes each run and each individual row independently
// addressable in the sequential value.
func encodePackedTail(ctx context.Context, tx *bolt.Tx, d *taskDelta) ([]byte, int, error) {
	if len(d.runs) == 0 || len(d.runs) > maxTailRuns {
		return nil, 0, fmt.Errorf("refund packed tail has no bounded run directory")
	}
	data := binary.BigEndian.AppendUint32(bytes.Clone(d.digest[:]), uint32(len(d.runs)))
	seen := make(map[runKey]bool, len(d.runs))
	cursor := tx.Bucket(factBucket).Cursor()
	count, size := 0, 0
	for _, run := range d.runs {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		if seen[run.key] {
			return nil, 0, fmt.Errorf("duplicate refund packed tail run")
		}
		seen[run.key] = true
		data = append(data, run.key[:]...)
		data = append(data, run.hash[:]...)
		header := len(data)
		data = binary.BigEndian.AppendUint64(data, 0)
		start, rows := len(data), 0
		h := sha256.New()
		expected := evidence.HashPrefix + hex.EncodeToString(run.key[:])
		for key, raw := cursor.Seek(run.key[:]); bytes.HasPrefix(key, run.key[:]); key, raw = cursor.Next() {
			if err := ctx.Err(); err != nil {
				return nil, 0, err
			}
			if len(key) != len(factKey{}) || count >= maxOverlapFacts || len(raw) > maxBlockBytes-size {
				return nil, 0, fmt.Errorf("refund packed tail exceeds its bounded facts or bytes")
			}
			if _, ok := d.decodeTailFact(raw, expected, 0, nil); !ok {
				return nil, 0, fmt.Errorf("invalid refund packed tail fact")
			}
			_, _ = h.Write(raw)
			data = append(data, key[len(runKey{}):]...)
			data = binary.BigEndian.AppendUint32(data, uint32(len(raw)))
			data = append(data, raw...)
			count++
			rows++
			size += len(raw)
		}
		if !bytes.Equal(h.Sum(nil), run.hash[:]) {
			return nil, 0, fmt.Errorf("refund packed tail run hash mismatch")
		}
		binary.BigEndian.PutUint32(data[header:], uint32(rows))
		binary.BigEndian.PutUint32(data[header+4:], uint32(len(data)-start))
	}
	return data, count, ctx.Err()
}

func writePackedTail(ctx context.Context, tx *bolt.Tx, d *taskDelta, raw []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if tx.Bucket(packedTailBucket) != nil {
		if err := tx.DeleteBucket(packedTailBucket); err != nil {
			return err
		}
	}
	bucket, err := tx.CreateBucket(packedTailBucket)
	if err != nil {
		return err
	}
	if err := bucket.SetSequence(d.base); err != nil {
		return err
	}
	if err := bucket.Put(packedTailData, raw); err != nil {
		return err
	}
	// The checked transaction seal is common to both optional packed layouts.
	seal := compactSeal{tx.ID(), d.base, d.through, sha256.Sum256(raw)}
	if err := bucket.Put(compactTaskState, seal.encode()); err != nil {
		return err
	}
	return ctx.Err()
}

// A fresh ordinary query may read the bounded physical copy in its current
// transaction. No pointer, decoded observation or verification is retained
// for another query. The directory and each visible run are authenticated
// again against the original run summary before any graph can see the rows.
func (d *taskDelta) readPackedTail(ctx context.Context, tx *bolt.Tx, positions map[runKey]int, at *time.Time) ([]tailFact, map[runKey]bool) {
	if tx.Writable() || ctx.Err() != nil {
		return nil, nil
	}
	bucket := tx.Bucket(packedTailBucket)
	seal, ok := readCompactSeal(bucket, tx.ID(), d.base, d.through)
	if !ok {
		return nil, nil
	}
	raw := bucket.Get(packedTailData)
	if len(raw) < tailPackHeader || len(raw) > maxTailPackBytes || sha256.Sum256(raw) != seal.digest ||
		!bytes.Equal(raw[:sha256.Size], d.digest[:]) {
		return nil, nil
	}
	runs := d.readRuns(tx, tx.ID())
	if len(runs) == 0 || int(binary.BigEndian.Uint32(raw[sha256.Size:])) != len(runs) {
		return nil, nil
	}
	return d.decodePackedTail(ctx, raw[tailPackHeader:], runs, positions, at)
}

func (d *taskDelta) decodePackedTail(ctx context.Context, data []byte, runs []tailRun, positions map[runKey]int, at *time.Time) ([]tailFact, map[runKey]bool) {
	known := make(map[runKey]bool, len(runs))
	var rows []tailFact
	count, size := 0, 0
	for _, run := range runs {
		if ctx.Err() != nil || len(data) < tailPackRunHeader || known[run.key] ||
			!bytes.Equal(data[:sha256.Size], run.key[:]) || !bytes.Equal(data[sha256.Size:2*sha256.Size], run.hash[:]) {
			return nil, nil
		}
		known[run.key] = true
		rowCount := int(binary.BigEndian.Uint32(data[2*sha256.Size:]))
		length := int(binary.BigEndian.Uint32(data[2*sha256.Size+4:]))
		data = data[tailPackRunHeader:]
		if rowCount < 0 || rowCount > maxOverlapFacts-count || length < 0 || length > len(data) || length < rowCount*tailPackRowHeader {
			return nil, nil
		}
		rawSize := length - rowCount*tailPackRowHeader
		if rawSize > maxBlockBytes-size {
			return nil, nil
		}
		count, size = count+rowCount, size+rawSize
		body := data[:length]
		data = data[length:]
		pos, visible := positions[run.key]
		h := sha256.New()
		expected := evidence.HashPrefix + hex.EncodeToString(run.key[:])
		var prior uint64
		for i := 0; i < rowCount; i++ {
			if ctx.Err() != nil || len(body) < tailPackRowHeader {
				return nil, nil
			}
			ordinal := binary.BigEndian.Uint64(body)
			n := int(binary.BigEndian.Uint32(body[8:]))
			body = body[tailPackRowHeader:]
			if i > 0 && ordinal <= prior || n <= 0 || n > len(body) {
				return nil, nil
			}
			prior = ordinal
			raw := body[:n]
			body = body[n:]
			if visible {
				_, _ = h.Write(raw)
				item, ok := d.decodeTailFact(raw, expected, pos, at)
				if !ok {
					return nil, nil
				}
				if len(item.refs) != 0 {
					rows = append(rows, item)
				}
			}
		}
		if len(body) != 0 || visible && !bytes.Equal(h.Sum(nil), run.hash[:]) {
			return nil, nil
		}
	}
	if len(data) != 0 || ctx.Err() != nil {
		return nil, nil
	}
	return rows, known
}
