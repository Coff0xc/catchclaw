package livefeed

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	bolt "go.etcd.io/bbolt"
)

const ErrCorrelationQuery reason = "invalid_correlation_query"

type CorrelationProgress struct {
	AppliedBatches      uint64 `json:"applied_batches"`
	PendingBatches      uint64 `json:"pending_batches"`
	CheckpointedBatches uint64 `json:"checkpointed_batches"`
	IndexReady          bool   `json:"index_ready"`
	QueryBudgetExceeded bool   `json:"query_budget_exceeded"`
}

type correlationSource struct {
	id    string
	point correlationPoint
}

// EvaluateCorrelation evaluates a mapping against the durable local receipt
// prefix. It advances at most one bounded segment; the caller may repeat a
// pending query. It returns receiver metadata for publication-time rechecks.
func (s *Store) EvaluateCorrelation(ctx context.Context, set crossplatform.MappingSet, q crossplatform.Query, expiresAt time.Time) (crossplatform.Report, runtimeview.Snapshot, CorrelationProgress, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var report crossplatform.Report
	var heads runtimeview.Snapshot
	var stats CorrelationProgress
	if err := ctx.Err(); err != nil {
		return report, heads, stats, err
	}
	at, err := s.now()
	if err != nil {
		return report, heads, stats, publicError(err)
	}
	if !expiresAt.IsZero() && !at.Before(expiresAt) {
		return report, heads, stats, errExpired
	}
	if q.At.IsZero() {
		q.At = at
	}
	if q.KnownAt.IsZero() {
		q.KnownAt = at
	}
	if q.At.After(at) || q.KnownAt.After(at) || q.KnownAt.Before(q.At) || q.TenantID != s.reg.policy.TenantID ||
		q.Region != s.reg.policy.Region || q.RootTaskID != set.RootTaskID {
		return report, heads, stats, ErrCorrelationQuery
	}
	var scopes []ingest.Scope
	required := make(map[string]bool)
	for _, endpoint := range set.Required {
		if !slices.Contains(scopes, endpoint.Scope) {
			scopes = append(scopes, endpoint.Scope)
		}
		for _, id := range []string{endpoint.TaskSourceID, endpoint.InvocationSourceID, endpoint.OutcomeSourceID} {
			required[id] = true
		}
	}
	policy, err := (selection{scopes: scopes}).policy(s.reg.policy)
	if err != nil {
		return report, heads, stats, ErrCorrelationQuery
	}
	if crossplatform.ValidateMappings(policy, set) != nil {
		return report, heads, stats, ErrCorrelationQuery
	}
	var m *manifest
	var points map[string]correlationPoint
	read := func(tx *bolt.Tx) error {
		var err error
		m, err = load(tx, s.reg, at)
		if err != nil {
			return err
		}
		heads = m.metadata(policy, at)
		if heads.Validate(policy) != nil {
			return errCorrupt
		}
		points = make(map[string]correlationPoint, len(required))
		stats.PendingBatches, stats.CheckpointedBatches = 0, 0
		for _, state := range heads.Sources {
			if !required[state.SourceID] || !state.Active {
				continue
			}
			index, err := openCorrelationIndex(tx, m, state.SourceID)
			if err != nil {
				return err
			}
			point, err := index.load(m.Sources[state.SourceID])
			if err != nil {
				return err
			}
			points[state.SourceID] = point
			stats.CheckpointedBatches += point.Sequence
			stats.PendingBatches += state.LastSequence - point.Sequence
		}
		stats.IndexReady = stats.PendingBatches == 0
		return s.verifyCorrelation(ctx, m, heads, expiresAt)
	}
	if err := s.db.View(read); err != nil {
		return report, runtimeview.Snapshot{}, stats, publicError(err)
	}
	if !stats.IndexReady {
		pending := stats.PendingBatches
		if err := s.advanceCorrelation(ctx, m, policy, heads, points, expiresAt); err != nil {
			return report, runtimeview.Snapshot{}, stats, publicError(err)
		}
		if err := s.db.View(read); err != nil {
			return report, runtimeview.Snapshot{}, stats, publicError(err)
		}
		if stats.PendingBatches >= pending {
			return report, runtimeview.Snapshot{}, stats, errCorrupt
		}
		stats.AppliedBatches = pending - stats.PendingBatches
	}
	err = s.db.View(func(tx *bolt.Tx) error {
		var err error
		budget := correlationBudget{records: correlationQueryRecords, bytes: correlationQueryBytes}
		report, err = crossplatform.EvaluateProjected(heads, policy, set, q, stats.IndexReady, func(source ingest.Source, role string, mapping crossplatform.MappingState, q crossplatform.Query) (crossplatform.ProjectedSource, error) {
			index, err := openCorrelationIndex(tx, m, source.ID)
			if err != nil {
				return crossplatform.ProjectedSource{}, err
			}
			p, err := index.prefix(q.KnownAt, points[source.ID])
			if err != nil {
				return p, err
			}
			if stats.IndexReady {
				if err := index.readRows(ctx, source, mapping, q, &p, &budget); err != nil {
					return p, err
				}
			}
			stats.QueryBudgetExceeded = stats.QueryBudgetExceeded || p.BudgetExceeded
			return p, nil
		})
		if err != nil {
			return err
		}
		return s.verifyCorrelation(ctx, m, heads, expiresAt)
	})
	if err != nil {
		return crossplatform.Report{}, runtimeview.Snapshot{}, stats, publicError(err)
	}
	return report, heads, stats, nil
}

func (s *Store) verifyCorrelation(ctx context.Context, m *manifest, heads runtimeview.Snapshot, expiresAt time.Time) error {
	end, err := s.now()
	if err != nil {
		return err
	}
	if !expiresAt.IsZero() && !end.Before(expiresAt) {
		return errExpired
	}
	for _, state := range heads.Sources {
		if m.Sources[state.SourceID].active(end) != state.Active {
			return reason("snapshot_changed")
		}
	}
	return ctx.Err()
}

func (s *Store) advanceCorrelation(ctx context.Context, m *manifest, policy ingest.Policy, heads runtimeview.Snapshot,
	points map[string]correlationPoint, expiresAt time.Time) error {
	var sources []correlationSource
	for id, point := range points {
		if m.Sources[id].Sequence > point.Sequence {
			sources = append(sources, correlationSource{id, point})
		}
	}
	// A new or short source prefix cannot be starved by one high-volume
	// connector. All writes still follow the original per-source sequence.
	slices.SortFunc(sources, func(a, b correlationSource) int {
		return cmp.Or(cmp.Compare(a.point.Sequence, b.point.Sequence), cmp.Compare(a.id, b.id))
	})
	return s.db.Update(func(tx *bolt.Tx) error {
		var applied, bytesRead, recordCount int
		for _, source := range sources {
			if applied >= correlationSegmentBatches {
				break
			}
			var index correlationIndex
			point := source.point
			p := m.Sources[source.id]
			for point.Sequence < p.Sequence {
				if err := ctx.Err(); err != nil {
					return err
				}
				if applied >= correlationSegmentBatches {
					break
				}
				r, err := readRecord(tx, source.id, point.Sequence+1)
				if err != nil {
					return err
				}
				if r.Previous != point.Generation || r.GrantGeneration > p.GrantGeneration || r.Generation > p.LastReceipt ||
					r.ReceivedAt.Before(point.ReceivedAt) || r.ReceivedAt.After(p.ReceivedAt) ||
					r.Sequence == p.Sequence && (r.Generation != p.LastReceipt || !r.ReceivedAt.Equal(p.ReceivedAt)) {
					return errCorrupt
				}
				if applied != 0 && (bytesRead+r.BatchBytes > correlationSegmentBytes || recordCount+r.Observations > correlationSegmentRecords) {
					break
				}
				if index.bucket == nil {
					index, err = openCorrelationIndex(tx, m, source.id)
					if err != nil {
						return err
					}
				}
				received, err := r.received(tx)
				if err != nil {
					return err
				}
				view := heads
				view.Batches = []runtimeview.ReceivedBatch{received}
				if view.Validate(policy) != nil {
					return errCorrupt
				}
				if err := index.apply(ctx, r, received, &point); err != nil {
					return err
				}
				applied++
				bytesRead += r.BatchBytes
				recordCount += r.Observations
			}
		}
		if applied == 0 {
			return errCorrupt
		}
		if err := markCheckpointWrite(tx); err != nil {
			return err
		}
		if err := markAssetIndexWrite(tx); err != nil {
			return err
		}
		return s.verifyCorrelation(ctx, m, heads, expiresAt)
	})
}
