package livefeed

import (
	"context"
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	bolt "go.etcd.io/bbolt"
)

const (
	maxCatchupBatches = 2048
	maxCatchupBytes   = 32 << 20
	maxCatchupRecords = 16384
	segmentBatches    = 128
	segmentBytes      = 4 << 20
	segmentRecords    = 2048
)

// PreflightStats reports receiver work, never a spending or coverage claim.
// Reads include newly applied batches and selected original witnesses.
type PreflightStats struct {
	Applied, Reused, Pending         uint64
	ReadBatches, ReadBytes, Segments uint64
}

type review struct {
	req       preflight.Request
	maxAge    time.Duration
	expiresAt time.Time
	stats     PreflightStats
	records   int
	paused    bool
	heads     runtimeview.Snapshot
	decision  preflight.Decision
}

// EvaluatePreflight folds committed source positions, then evaluates against
// one fresh, locked capture. The caller supplies its consumer expiry and must
// recheck authorization and selected heads before publishing a response.
// The returned snapshot is metadata only, even after complete catch-up.
func (s *Store) EvaluatePreflight(ctx context.Context, req preflight.Request, maxSourceAge time.Duration, expiresAt time.Time) (preflight.Decision, runtimeview.Snapshot, PreflightStats, error) {
	q := review{req: req, maxAge: maxSourceAge, expiresAt: expiresAt}
	for {
		done, err := s.reviewStep(ctx, &q)
		if err != nil {
			return preflight.Decision{}, runtimeview.Snapshot{}, q.stats, publicError(err)
		}
		if done {
			return q.decision, q.heads, q.stats, nil
		}
		// Release the writer between segments. The next capture must see a
		// concurrent grant update, new gap or publication before deciding.
	}
}

func (s *Store) reviewStep(ctx context.Context, q *review) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	at, err := s.now()
	if err != nil {
		return false, err
	}
	if !q.expiresAt.IsZero() && !at.Before(q.expiresAt) {
		return false, errExpired
	}
	policy, err := (selection{scopes: []ingest.Scope{q.req.Scope}}).policy(s.reg.policy)
	if err != nil {
		return false, err
	}
	if q.req.TenantID != policy.TenantID || q.req.Region != policy.Region {
		return false, errScope
	}
	var m *manifest
	var c preflight.Checkpoint
	var apply bool
	err = s.db.View(func(tx *bolt.Tx) error {
		var readErr error
		m, readErr = load(tx, s.reg, at)
		if readErr != nil {
			return readErr
		}
		q.heads = m.metadata(policy, at)
		if q.heads.Validate(policy) != nil {
			return errCorrupt
		}
		index, readErr := openCheckpoint(tx, m, q.req.Scope)
		if readErr != nil {
			return readErr
		}
		c, readErr = index.load()
		if readErr != nil {
			return readErr
		}
		until := q.expiresAt
		canApply := true
		var covered, pending uint64
		for _, src := range policy.Sources {
			p := m.Sources[src.ID]
			if p.active(at) && (until.IsZero() || p.ExpiresAt.Before(until)) {
				until = p.ExpiresAt
			}
			if !reviewSource(src) {
				continue
			}
			if !p.active(at) || p.GapThrough > p.Sequence || p.Sequence == 0 {
				canApply = false
			}
			point := c.Points[src.ID]
			if point.ThroughSequence > p.Sequence || point.ReceiptGeneration > p.LastReceipt || point.GrantGeneration > p.GrantGeneration ||
				point.LastReceivedAt.After(p.ReceivedAt) || point.ThroughSequence == p.Sequence &&
				(point.ReceiptGeneration != p.LastReceipt || !point.LastReceivedAt.Equal(p.ReceivedAt)) {
				return errCorrupt
			}
			covered += point.ThroughSequence
			pending += p.Sequence - point.ThroughSequence
		}
		q.stats.Pending = pending
		if covered < q.stats.Applied {
			return errCorrupt
		}
		q.stats.Reused = covered - q.stats.Applied
		apply = canApply && pending != 0 && !q.paused
		if apply {
			return nil
		}
		remaining := MaxSnapshotBytes
		read := func(id string, seq uint64) (runtimeview.ReceivedBatch, error) {
			if err := ctx.Err(); err != nil {
				return runtimeview.ReceivedBatch{}, err
			}
			r, err := readRecord(tx, id, seq)
			if err != nil {
				return runtimeview.ReceivedBatch{}, err
			}
			if r.BatchBytes > remaining {
				return runtimeview.ReceivedBatch{}, preflight.ErrWitnessBudget
			}
			remaining -= r.BatchBytes
			return q.receive(tx, policy, r)
		}
		q.decision, readErr = c.Evaluate(index, q.heads, policy, q.req, q.maxAge, until, read)
		if readErr != nil {
			return readErr
		}
		return s.verifyReview(ctx, q, m)
	})
	if err != nil || !apply {
		return true, err
	}
	next := q.stats
	err = s.db.Update(func(tx *bolt.Tx) error {
		index, err := openCheckpoint(tx, m, q.req.Scope)
		if err != nil {
			return err
		}
		if err := q.advance(ctx, tx, m, &c, index, policy); err != nil {
			return err
		}
		if q.stats.Applied == next.Applied {
			return errUnchanged
		}
		if err := index.Put("state", "v1", c); err != nil {
			return err
		}
		return s.verifyReview(ctx, q, m)
	})
	if errors.Is(err, errUnchanged) {
		return false, nil
	}
	if err != nil {
		q.stats = next
		return false, err
	}
	q.stats.Segments++
	return false, nil
}

func reviewSource(src ingest.Source) bool {
	// Tool spans and business outcomes belong to the separate correlation view.
	return src.Schema != ingest.ToolCallsSchema && src.Schema != ingest.BusinessSchema
}

func (s *Store) verifyReview(ctx context.Context, q *review, m *manifest) error {
	end, err := s.now()
	if err != nil {
		return err
	}
	for _, state := range q.heads.Sources {
		if m.Sources[state.SourceID].active(end) != state.Active {
			return reason("snapshot_changed")
		}
	}
	if q.decision.ValidUntil != nil && !end.Before(*q.decision.ValidUntil) ||
		!q.expiresAt.IsZero() && q.heads.CapturedAt.Before(q.expiresAt) && !end.Before(q.expiresAt) {
		return reason("snapshot_changed")
	}
	return ctx.Err()
}

func (q *review) receive(tx *bolt.Tx, policy ingest.Policy, r record) (runtimeview.ReceivedBatch, error) {
	rb, err := r.received(tx)
	if err != nil {
		return runtimeview.ReceivedBatch{}, err
	}
	view := q.heads
	view.Batches = []runtimeview.ReceivedBatch{rb}
	if view.Validate(policy) != nil {
		return runtimeview.ReceivedBatch{}, errCorrupt
	}
	q.stats.ReadBatches++
	q.stats.ReadBytes += uint64(r.BatchBytes)
	return rb, nil
}

func (q *review) advance(ctx context.Context, tx *bolt.Tx, m *manifest, c *preflight.Checkpoint, index checkpointIndex, policy ingest.Policy) error {
	initial, records := q.stats, q.records
	for _, src := range policy.Sources {
		if !reviewSource(src) {
			continue
		}
		p := m.Sources[src.ID]
		for point := c.Points[src.ID]; point.ThroughSequence < p.Sequence; point = c.Points[src.ID] {
			if err := ctx.Err(); err != nil {
				return err
			}
			r, err := readRecord(tx, src.ID, point.ThroughSequence+1)
			if err != nil {
				return err
			}
			if r.Previous != point.ReceiptGeneration || r.GrantGeneration > p.GrantGeneration || r.Generation > p.LastReceipt ||
				r.Sequence == p.Sequence && r.Generation != p.LastReceipt {
				return errCorrupt
			}
			if q.stats.Applied >= maxCatchupBatches || q.stats.ReadBytes+uint64(r.BatchBytes) > maxCatchupBytes ||
				q.records+r.Observations > maxCatchupRecords {
				q.paused = true
				return nil
			}
			if q.stats.Applied-initial.Applied >= segmentBatches ||
				q.stats.Applied > initial.Applied && (q.stats.ReadBytes-initial.ReadBytes+uint64(r.BatchBytes) > segmentBytes ||
					q.records-records+r.Observations > segmentRecords) {
				return nil
			}
			rb, err := q.receive(tx, policy, r)
			if err != nil {
				return err
			}
			digest := string(tx.Bucket(runs).Get([]byte(r.RunID)))
			if err := c.Apply(index, rb, r.Generation, r.GrantGeneration, digest); err != nil {
				return err
			}
			q.records += r.Observations
			q.stats.Applied++
		}
	}
	return nil
}
