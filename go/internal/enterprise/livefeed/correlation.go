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
	AppliedBatches        uint64     `json:"applied_batches"`
	PendingBatches        uint64     `json:"pending_batches"`
	CheckpointedBatches   uint64     `json:"checkpointed_batches"`
	IndexReady            bool       `json:"index_ready"`
	QueryBudgetExceeded   bool       `json:"query_budget_exceeded"`
	CapturedAt            time.Time  `json:"captured_at"`
	RequiredSources       int        `json:"required_sources"`
	BlockedSources        int        `json:"blocked_sources"`
	OldestActiveReceiptAt *time.Time `json:"oldest_active_receipt_at,omitempty"`
}

type correlationSource struct {
	id    string
	point correlationPoint
}

type correlationCapture struct {
	manifest *manifest
	policy   ingest.Policy
	heads    runtimeview.Snapshot
	points   map[string]correlationPoint
	stats    CorrelationProgress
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
	capture, err := s.correlationWork(ctx, set, at, expiresAt, true)
	if err != nil {
		return report, heads, stats, publicError(err)
	}
	heads, stats = capture.heads, capture.stats
	err = s.db.View(func(tx *bolt.Tx) error {
		var err error
		budget := correlationBudget{records: correlationQueryRecords, bytes: correlationQueryBytes}
		report, err = crossplatform.EvaluateProjected(heads, capture.policy, set, q, stats.IndexReady, func(source ingest.Source, role string, mapping crossplatform.MappingState, q crossplatform.Query) (crossplatform.ProjectedSource, error) {
			index, err := openCorrelationIndex(tx, capture.manifest, source.ID)
			if err != nil {
				return crossplatform.ProjectedSource{}, err
			}
			p, err := index.prefix(q.KnownAt, capture.points[source.ID])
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
		return s.verifyCorrelation(ctx, capture.manifest, heads, expiresAt)
	})
	if err != nil {
		return crossplatform.Report{}, runtimeview.Snapshot{}, stats, publicError(err)
	}
	return report, heads, stats, nil
}

func (s *Store) correlationWork(ctx context.Context, set crossplatform.MappingSet, at, expiresAt time.Time, advance bool) (correlationCapture, error) {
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
	if err != nil || crossplatform.ValidateMappings(policy, set) != nil {
		return correlationCapture{}, ErrCorrelationQuery
	}
	capture := correlationCapture{policy: policy}
	read := func(tx *bolt.Tx) error {
		m, err := s.loadManifest(tx, s.reg, at)
		if err != nil {
			return err
		}
		capture.manifest = m
		capture.heads = m.metadata(policy, at)
		if capture.heads.Validate(policy) != nil {
			return errCorrupt
		}
		capture.points = make(map[string]correlationPoint, len(required))
		capture.stats = CorrelationProgress{CapturedAt: at, RequiredSources: len(required)}
		for _, state := range capture.heads.Sources {
			if !required[state.SourceID] {
				continue
			}
			if !state.Active || state.Gap || state.LastSequence == 0 {
				capture.stats.BlockedSources++
			}
			if !state.Active {
				continue
			}
			if !state.Gap && state.LastSequence != 0 && (capture.stats.OldestActiveReceiptAt == nil ||
				state.LastReceivedAt.Before(*capture.stats.OldestActiveReceiptAt)) {
				receipt := state.LastReceivedAt
				capture.stats.OldestActiveReceiptAt = &receipt
			}
			index, err := openCorrelationIndex(tx, m, state.SourceID)
			if err != nil {
				return err
			}
			point, err := index.load(m.Sources[state.SourceID])
			if err != nil {
				return err
			}
			capture.points[state.SourceID] = point
			capture.stats.CheckpointedBatches += point.Sequence
			capture.stats.PendingBatches += state.LastSequence - point.Sequence
		}
		capture.stats.IndexReady = capture.stats.PendingBatches == 0
		return s.verifyCorrelation(ctx, m, capture.heads, expiresAt)
	}
	if err := s.db.View(read); err != nil {
		return correlationCapture{}, err
	}
	if advance && !capture.stats.IndexReady {
		pending := capture.stats.PendingBatches
		if err := s.advanceCorrelation(ctx, capture.manifest, policy, capture.heads, capture.points, expiresAt); err != nil {
			return correlationCapture{}, err
		}
		if err := s.db.View(read); err != nil {
			return correlationCapture{}, err
		}
		if capture.stats.PendingBatches >= pending {
			return correlationCapture{}, errCorrupt
		}
		capture.stats.AppliedBatches = pending - capture.stats.PendingBatches
	}
	return capture, nil
}

// AdvanceCorrelation performs one bounded checkpoint transaction for an
// operator-registered mapping and returns aggregate source progress without
// opening its observation query or attributing any business outcome.
func (s *Store) AdvanceCorrelation(ctx context.Context, set crossplatform.MappingSet) (CorrelationProgress, error) {
	return s.correlationPositions(ctx, set, true)
}

// CorrelationProgress reads current positions for the selected mapping. The
// caller must apply its own mapping and consumer-scope authorization.
func (s *Store) CorrelationProgress(ctx context.Context, set crossplatform.MappingSet) (CorrelationProgress, error) {
	return s.correlationPositions(ctx, set, false)
}

func (s *Store) correlationPositions(ctx context.Context, set crossplatform.MappingSet, advance bool) (CorrelationProgress, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return CorrelationProgress{}, err
	}
	at, err := s.now()
	if err != nil {
		return CorrelationProgress{}, publicError(err)
	}
	capture, err := s.correlationWork(ctx, set, at, time.Time{}, advance)
	if err != nil {
		return CorrelationProgress{}, publicError(err)
	}
	return capture.stats, nil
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
