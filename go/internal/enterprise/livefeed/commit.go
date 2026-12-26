package livefeed

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// The producer only receives an acknowledgement of intake. It cannot set
// ReceivedAt or use this receipt as an approval or business outcome.
type Receipt struct {
	Code         string    `json:"code"`
	Sequence     uint64    `json:"sequence,omitempty"`
	ReceivedAt   time.Time `json:"received_at,omitzero"`
	NextSequence uint64    `json:"next_sequence,omitempty"`
}

type record struct {
	SourceID        string    `json:"source_id"`
	Sequence        uint64    `json:"sequence"`
	Generation      uint64    `json:"generation"`
	GrantGeneration uint64    `json:"grant_generation"`
	Previous        uint64    `json:"previous,omitempty"`
	ReceivedAt      time.Time `json:"received_at"`
	RunID           string    `json:"run_id"`
	InputDigest     string    `json:"input_digest"`
	BatchDigest     string    `json:"batch_digest"`
	BatchBytes      int       `json:"batch_bytes"`
	Observations    int       `json:"observations"`
}

func receiptKey(source string, sequence uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte(source), 0), sequence)
}

func generationKey(n uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, n)
}

func readRecord(tx *bolt.Tx, source string, seq uint64) (record, error) {
	var r record
	raw := tx.Bucket(receipts).Get(receiptKey(source, seq))
	if len(raw) == 0 || len(raw) > 4096 || json.Unmarshal(raw, &r) != nil ||
		r.SourceID != source || r.Sequence != seq || r.Generation == 0 || r.GrantGeneration == 0 ||
		r.ReceivedAt.IsZero() || r.Previous >= r.Generation || (seq == 1) != (r.Previous == 0) ||
		!evidence.IsHash(r.RunID) || !evidence.IsHash(r.InputDigest) || !evidence.IsHash(r.BatchDigest) ||
		r.BatchBytes < 1 || r.BatchBytes > MaxSnapshotBytes || r.Observations < 0 || r.Observations > ingest.MaxRuntimeRecords ||
		string(tx.Bucket(runs).Get([]byte(r.RunID))) != evidence.HashBytes(raw) {
		return record{}, errCorrupt
	}
	return r, nil
}

func (r record) body(tx *bolt.Tx) ([]byte, error) {
	body := tx.Bucket(batches).Get(generationKey(r.Generation))
	if len(body) != r.BatchBytes || evidence.HashBytes(body) != r.BatchDigest {
		return nil, errCorrupt
	}
	return body, nil
}

// Event identity includes the registered source, event ID and revision. A
// second full snapshot may repeat a fact, but not silently change it under
// the same identity. Receipt time and batch ID are intentionally excluded.
func rememberEvents(ctx context.Context, tx *bolt.Tx, batch ingest.Batch) error {
	b := tx.Bucket(events)
	for _, obs := range batch.Observations {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := json.Marshal(struct {
			Kind  string
			At    *time.Time
			Facts json.RawMessage
		}{obs.Kind, obs.ObservedAt, obs.Facts})
		if err != nil {
			return err
		}
		id, digest := []byte(obs.ID), []byte(evidence.HashBytes(raw))
		if old := b.Get(id); old != nil {
			if !bytes.Equal(old, digest) {
				return errEvent
			}
			continue
		}
		if err := b.Put(id, digest); err != nil {
			return err
		}
	}
	return nil
}

func commitBatch(ctx context.Context, tx *bolt.Tx, m *manifest, p *progress, batch ingest.Batch, at time.Time) error {
	if p.Sequence != 0 {
		last, err := readRecord(tx, batch.Run.SourceID, p.Sequence)
		if err != nil || last.Generation != p.LastReceipt || !last.ReceivedAt.Equal(p.ReceivedAt) || last.GrantGeneration > p.GrantGeneration {
			return errCorrupt
		}
		if _, err := last.body(tx); err != nil {
			return err
		}
	}
	if err := rememberEvents(ctx, tx, batch); err != nil {
		return err
	}
	raw, err := json.Marshal(batch)
	if err != nil || len(raw) > MaxSnapshotBytes {
		return errStorage
	}
	m.advance(at)
	run := batch.Run
	r := record{
		SourceID: run.SourceID, Sequence: p.Sequence + 1, Generation: m.Generation, GrantGeneration: p.GrantGeneration,
		Previous: p.LastReceipt, ReceivedAt: at, RunID: run.RunID, InputDigest: run.InputDigest, BatchDigest: evidence.HashBytes(raw),
		BatchBytes: len(raw), Observations: len(batch.Observations),
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		return err
	}
	key, slot := generationKey(m.Generation), receiptKey(run.SourceID, r.Sequence)
	if tx.Bucket(batches).Get(key) != nil || tx.Bucket(receipts).Get(slot) != nil {
		return errCorrupt
	}
	if err := tx.Bucket(batches).Put(key, raw); err != nil {
		return err
	}
	if err := tx.Bucket(receipts).Put(slot, encoded); err != nil {
		return err
	}
	if err := tx.Bucket(runs).Put([]byte(run.RunID), []byte(evidence.HashBytes(encoded))); err != nil {
		return err
	}
	p.Sequence, p.LastReceipt, p.ReceivedAt = r.Sequence, m.Generation, at
	if p.Sequence == p.GapThrough {
		p.GapThrough = 0
	}
	return m.save(tx)
}

func (s *Store) check(a proof) (ingest.Route, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, err := s.now()
	if err != nil {
		return ingest.Route{}, time.Time{}, err
	}
	src, err := s.reg.authorize(a, now)
	return src.route, now, err
}

func (s *Store) accept(ctx context.Context, a proof, seq uint64, data []byte) (Receipt, error) {
	route, received, err := s.check(a)
	if err != nil {
		return Receipt{}, err
	}
	batch, err := ingest.NormalizeRuntime(route, data, received)
	if err != nil {
		var issue *ingest.Failure
		if errors.As(err, &issue) {
			return Receipt{}, reason(issue.Code)
		}
		return Receipt{}, reason("invalid_export")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now, err := s.now()
	if err != nil {
		return Receipt{}, err
	}
	if _, err = s.reg.authorize(a, now); err != nil {
		return Receipt{}, err
	}
	// Use the serialized receiver time for all observations and the receipt.
	// Concurrent decoders can finish in a different order than they began.
	for i := range batch.Observations {
		batch.Observations[i].IngestedAt = now
	}
	var out Receipt
	err = s.db.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		m, err := load(tx, s.reg, now)
		if err != nil {
			return err
		}
		p := m.Sources[a.source]
		run := batch.Run
		switch {
		case seq <= p.Sequence:
			previous, readErr := readRecord(tx, a.source, seq)
			if readErr != nil {
				return readErr
			}
			if _, readErr := previous.body(tx); readErr != nil {
				return readErr
			}
			if previous.RunID != run.RunID || previous.InputDigest != run.InputDigest {
				return errSequence
			}
			out = Receipt{Code: "replayed", Sequence: seq, ReceivedAt: previous.ReceivedAt}
			err = errUnchanged
		case tx.Bucket(runs).Get([]byte(run.RunID)) != nil:
			return errBatch
		case seq != p.Sequence+1:
			// Do not retain or auto-apply a skipped payload. The sender must
			// replay in order through the highest sequence observed.
			out = Receipt{Code: string(errGap), NextSequence: p.Sequence + 1}
			if seq > p.GapThrough {
				p.GapThrough = seq
				m.advance(now)
				err = m.save(tx)
			} else {
				err = errUnchanged
			}
		default:
			out = Receipt{Code: "accepted", Sequence: seq, ReceivedAt: now}
			err = commitBatch(ctx, tx, m, p, batch, now)
		}
		if err != nil && !errors.Is(err, errUnchanged) {
			return err
		}
		// Last gate before publication. A failed check rolls back the batch,
		// receipt, identity rows and source progress together.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		end, clockErr := s.now()
		if clockErr != nil {
			return clockErr
		}
		if _, grantErr := s.reg.authorize(a, end); grantErr != nil {
			return grantErr
		}
		return err
	})
	if err != nil && !errors.Is(err, errUnchanged) {
		return Receipt{}, publicError(err)
	}
	return out, nil
}
