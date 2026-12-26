package livefeed

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	bolt "go.etcd.io/bbolt"
)

const (
	MaxSnapshotBatches = 256
	MaxSnapshotBytes   = 16 << 20
)

type head struct {
	source               string
	sequence, generation uint64
	latest               time.Time
}

// Snapshot returns the newest bounded suffix of active sources, in commit
// order. It always includes all registered source states. Complete concerns
// extraction only: an inactive or interrupted source remains a coverage gap.
func (s *Store) Snapshot(ctx context.Context, limit int) (runtimeview.Snapshot, error) {
	if limit < 0 {
		return runtimeview.Snapshot{}, errLimit
	}
	if limit == 0 || limit > MaxSnapshotBatches {
		limit = MaxSnapshotBatches
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return runtimeview.Snapshot{}, err
	}
	at, err := s.now()
	if err != nil {
		return runtimeview.Snapshot{}, err
	}
	policy := s.reg.policy
	out := runtimeview.Snapshot{TenantID: policy.TenantID, Region: policy.Region, CapturedAt: at, Complete: true,
		Batches: []runtimeview.ReceivedBatch{}}
	err = s.db.View(func(tx *bolt.Tx) error {
		m, err := load(tx, s.reg, at)
		if err != nil {
			return err
		}
		out.Generation = m.visible(at)
		var heads []head
		for _, source := range policy.Sources {
			p := m.Sources[source.ID]
			active := p.active(at)
			out.Sources = append(out.Sources, runtimeview.SourceState{
				SourceID: source.ID, Scope: source.Scope, Active: active, LastSequence: p.Sequence,
				LastReceivedAt: p.ReceivedAt, Gap: p.GapThrough > p.Sequence,
			})
			if active && p.Sequence != 0 {
				heads = append(heads, head{source.ID, p.Sequence, p.LastReceipt, p.ReceivedAt})
			}
		}
		if err := extract(ctx, tx, heads, limit, &out); err != nil {
			return err
		}
		if err := out.Validate(policy); err != nil {
			return errCorrupt
		}
		end, err := s.now()
		if err != nil {
			return err
		}
		if m.visible(end) != out.Generation {
			return reason("snapshot_changed")
		}
		return ctx.Err()
	})
	if err != nil {
		return runtimeview.Snapshot{}, publicError(err)
	}
	return out, nil
}

// Use one metadata head per active source. Following each receipt's previous
// pointer avoids scanning an arbitrarily long history of revoked sources.
func extract(ctx context.Context, tx *bolt.Tx, heads []head, limit int, out *runtimeview.Snapshot) error {
	remaining, observations := MaxSnapshotBytes, runtimeview.MaxSnapshotObservations
	newer := out.CapturedAt
	previous := out.Generation + 1
	for len(heads) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(out.Batches) == limit {
			out.Complete = false
			break
		}
		pick := 0
		for i := range heads {
			if heads[i].generation > heads[pick].generation {
				pick = i
			}
		}
		h := &heads[pick]
		r, err := readRecord(tx, h.source, h.sequence)
		if err != nil {
			return err
		}
		if r.Generation != h.generation || r.Generation >= previous || r.ReceivedAt.After(h.latest) || r.ReceivedAt.After(newer) {
			return errCorrupt
		}
		if r.BatchBytes > remaining || r.Observations > observations {
			out.Complete = false
			break
		}
		body, err := r.body(tx)
		if err != nil {
			return err
		}
		var batch ingest.Batch
		if json.Unmarshal(body, &batch) != nil || batch.Run.SourceID != h.source || batch.Run.RunID != r.RunID ||
			batch.Run.InputDigest != r.InputDigest || len(batch.Observations) != r.Observations {
			return errCorrupt
		}
		out.Batches = append(out.Batches, runtimeview.ReceivedBatch{Sequence: r.Sequence, ReceivedAt: r.ReceivedAt, Batch: batch})
		observations -= len(batch.Observations)
		remaining -= len(body)
		newer, previous = r.ReceivedAt, r.Generation
		if r.Previous == 0 {
			heads = append(heads[:pick], heads[pick+1:]...)
		} else {
			h.sequence, h.generation, h.latest = h.sequence-1, r.Previous, r.ReceivedAt
		}
	}
	slices.Reverse(out.Batches)
	return nil
}
