package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// RepackCheckpoint is explicit maintenance of an existing verified v1
// checkpoint. It changes physical locality only. It does not build a missing
// checkpoint or make an invalidated one eligible again.
func (s *Store) RepackCheckpoint(ctx context.Context, at, known time.Time) (CheckpointReport, error) {
	return s.repackCheckpoint(ctx, at, known, pageSegmentLimit)
}

func (s *Store) repackCheckpoint(ctx context.Context, at, known time.Time, target int) (CheckpointReport, error) {
	if known.IsZero() {
		known = at
	}
	if at.IsZero() || known.Before(at) || target < pageEntrySize || target > pageSegmentLimit {
		return CheckpointReport{}, fmt.Errorf("invalid refund checkpoint layout or cutoffs")
	}
	var c checkpointCatalog
	pack := pagePacker{catalog: &c}
	digest := sha256.New()
	report := CheckpointReport{Schema: "catchclaw.refund-checkpoint-repack/v1"}
	start := time.Now()
	err := s.db.View(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		b, meta := tx.Bucket(checkpointBucket), tx.Bucket(metaBucket)
		if b == nil || meta == nil || b.Sequence() != meta.Sequence() {
			return fmt.Errorf("no matching refund checkpoint")
		}
		cache := s.currentCheckpoint(tx, b, meta.Sequence(), at, known)
		if cache == nil {
			return fmt.Errorf("no current refund checkpoint for these cutoffs")
		}
		c = cache.catalog
		_, coverage, err := s.checkpointCoverage(ctx, tx, c.Generation, c.At, c.KnownAt)
		if err != nil {
			return err
		}
		if coverage != c.Coverage {
			return fmt.Errorf("refund checkpoint coverage changed")
		}
		report.Scan = time.Since(start)
		start = time.Now()
		old := c.Segments
		c.Transaction, c.Bytes, c.Segments = tx.ID()+1, 0, nil
		var prior relationKey
		for _, segment := range old {
			raw := b.Get(segment.Hash[:])
			if len(raw) != segment.Bytes || sha256.Sum256(raw) != segment.Hash {
				return fmt.Errorf("invalid refund checkpoint segment")
			}
			if err := pack.copyEntries(ctx, raw, segment, target, &prior, digest); err != nil {
				return err
			}
		}
		// flush copies every referenced byte before leaving the read transaction.
		pack.flush()
		if c.Bytes != cache.catalog.Bytes {
			return fmt.Errorf("refund checkpoint layout size changed")
		}
		return nil
	})
	if err != nil {
		return CheckpointReport{}, err
	}
	header, err := c.encode()
	if err != nil {
		return CheckpointReport{}, err
	}
	report.At, report.KnownAt, report.Generation = c.At, c.KnownAt, c.Generation
	report.Tasks, report.Bytes, report.CatalogBytes, report.Segments = c.Tasks, c.Bytes, len(header), len(c.Segments)
	report.PageDigest = evidence.HashPrefix + hex.EncodeToString(digest.Sum(nil))
	report.Project = time.Since(start)
	start = time.Now()
	err = s.db.Update(func(tx *bolt.Tx) error {
		if tx.ID() != c.Transaction {
			return fmt.Errorf("refund state changed during checkpoint repack")
		}
		for _, name := range [][]byte{runsBucket, timeBucket} {
			if err := repackSourceBucket(ctx, tx, name); err != nil {
				return err
			}
		}
		return pack.commit(ctx, tx, header)
	})
	if err != nil {
		return CheckpointReport{}, err
	}
	report.Commit = time.Since(start)
	return report, nil
}

// Reuse the exact encoded body and citation ordinals. Validate every task
// and original uncompressed page, including single records over the target.
func (p *pagePacker) copyEntries(ctx context.Context, raw []byte, part pageSegment, target int, prior *relationKey, digest hash.Hash) error {
	next := part.Count * pageEntrySize
	for i := range part.Count {
		if err := ctx.Err(); err != nil {
			return err
		}
		row := raw[i*pageEntrySize : (i+1)*pageEntrySize]
		n := int(binary.BigEndian.Uint32(row[68:]))
		if int(binary.BigEndian.Uint32(row[64:])) != next || n < 1 || n > len(raw)-next {
			return fmt.Errorf("invalid refund page extent")
		}
		body := raw[next : next+n]
		next += n
		pos := 1
		if body[0] != 255 {
			pos += int(body[0]) * encodedCitationSize
		}
		var task struct {
			ID string `json:"root_task_id"`
		}
		if pos >= len(body) || json.Unmarshal(body[pos:], &task) != nil || task.ID == "" {
			return fmt.Errorf("invalid refund page identity")
		}
		entry := pageEntry{task: relationKey(row[:32]), hash: [sha256.Size]byte(row[32:64]), body: body}
		if entry.task != relation('t', task.ID) || bytes.Compare(prior[:], entry.task[:]) >= 0 {
			return fmt.Errorf("invalid refund task order")
		}
		if _, ok := p.catalog.decode(entry.body, task.ID, entry.hash); !ok {
			return fmt.Errorf("invalid refund page digest")
		}
		if p.bytes+pageEntrySize+n > target {
			p.flush()
		}
		p.entries = append(p.entries, entry)
		p.bytes += pageEntrySize + n
		*prior = entry.task
		_, _ = digest.Write(entry.task[:])
		_, _ = digest.Write(entry.hash[:])
	}
	if next != len(raw) || *prior != part.Last {
		return fmt.Errorf("invalid refund checkpoint directory")
	}
	return nil
}

// Rebuild only the two small authoritative header trees. Keep original
// bucket names, sequence numbers and bytes. A read still traverses the
// original runs and live gap signals, without trusting a covering mirror.
func repackSourceBucket(ctx context.Context, tx *bolt.Tx, name []byte) error {
	if !bytes.Equal(name, runsBucket) && !bytes.Equal(name, timeBucket) {
		return fmt.Errorf("not a refund source header bucket")
	}
	old := tx.Bucket(name)
	if old == nil {
		return fmt.Errorf("missing refund source headers")
	}
	sequence := old.Sequence()
	type pair struct{ key, value []byte }
	var rows []pair
	budget := maxCatalogBytes
	err := old.ForEach(func(k, v []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if v == nil || len(rows) >= maxCheckpointTasks || len(k)+len(v) > budget {
			return fmt.Errorf("invalid or oversized refund source headers")
		}
		budget -= len(k) + len(v)
		rows = append(rows, pair{bytes.Clone(k), bytes.Clone(v)})
		return nil
	})
	if err != nil {
		return err
	}
	if err := tx.DeleteBucket(name); err != nil {
		return err
	}
	dest, err := tx.CreateBucket(name)
	if err != nil {
		return err
	}
	dest.FillPercent = 0.95
	if err := dest.SetSequence(sequence); err != nil {
		return err
	}
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := dest.Put(row.key, row.value); err != nil {
			return err
		}
	}
	i := 0
	err = dest.ForEach(func(k, v []byte) error {
		if i >= len(rows) || !bytes.Equal(k, rows[i].key) || !bytes.Equal(v, rows[i].value) {
			return fmt.Errorf("refund source header bytes changed")
		}
		i++
		return nil
	})
	if err != nil {
		return err
	}
	if i != len(rows) || dest.Sequence() != sequence {
		return fmt.Errorf("refund source header count changed")
	}
	return ctx.Err()
}
