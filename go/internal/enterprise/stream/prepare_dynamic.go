package stream

import (
	"context"
	"fmt"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

// DynamicPreparation describes one explicit startup pass. Ready only means
// the read structures for this transaction could be prepared. ActiveGaps is
// a count of missing inputs, not an assurance about evidence completeness.
type DynamicPreparation struct {
	Generation         uint64        `json:"generation"`
	Ready              bool          `json:"ready"`
	Runs               int           `json:"runs"`
	ActiveGaps         int           `json:"active_gaps"`
	ConfigurationFacts int           `json:"configuration_facts"`
	TailState          string        `json:"tail_state"`
	TailRows           int           `json:"tail_rows"`
	Directory          time.Duration `json:"directory_ns"`
	Coverage           time.Duration `json:"coverage_ns"`
	Configuration      time.Duration `json:"configuration_ns"`
	Tail               time.Duration `json:"tail_ns"`
}

// PrepareDynamic validates the source directory, checks coverage, reads the
// non-behavior inputs and verifies a bounded tail for a long-lived reader.
// It accepts no task ID and reads no per-task index block, checkpoint or decision.
// PageWithReuse still checks the current transaction, both cutoffs, active
// gaps, configuration, relationships and policy on each request.
//
// A missing index or unverifiable optional journal returns Ready=false with
// no error. The ordinary query paths remain available. Source errors and
// cancellation are returned to the caller. No database writes are made.
func (s *Store) PrepareDynamic(ctx context.Context, at, knownAt time.Time) (DynamicPreparation, error) {
	var p DynamicPreparation
	if err := ctx.Err(); err != nil {
		return p, err
	}
	if at.IsZero() {
		return p, fmt.Errorf("dynamic preparation requires a business cutoff")
	}
	if knownAt.IsZero() {
		knownAt = at
	}
	err := s.db.View(func(tx *bolt.Tx) error {
		// This identity guard checks the active policy and registered
		// sources only. No stored page or checkpoint table is consulted.
		if err := s.authorizeCheckpoint(tx); err != nil {
			return err
		}
		if tx.Bucket(factBucket) == nil || tx.Bucket(joinBucket) == nil {
			return fmt.Errorf("missing refund observations or relationships")
		}
		p.Generation = tx.Bucket(metaBucket).Sequence()
		start := time.Now()
		visible, err := s.visibleRuns(ctx, tx, p.Generation, knownAt, nil)
		p.Directory = time.Since(start)
		if err != nil {
			return err
		}
		p.Runs = len(visible.batches)
		start = time.Now()
		gaps, err := s.activeGaps(ctx, tx, at, knownAt)
		p.Coverage = time.Since(start)
		if err != nil {
			return err
		}
		p.ActiveGaps = len(gaps)

		// Keep the cached directory immutable. Configuration and gaps
		// remain authoritative on every subsequent query.
		start = time.Now()
		globals := slices.Clone(visible.batches)
		if err := loadReplay(ctx, tx, globals, visible.positions, false); err != nil {
			return err
		}
		for _, batch := range globals {
			for _, item := range batch.Observations {
				if item.SourceRunID != batch.Run.RunID {
					return fmt.Errorf("invalid refund configuration source")
				}
			}
			p.ConfigurationFacts += len(batch.Observations)
		}
		p.Configuration = time.Since(start)

		start = time.Now()
		p.TailState = "unavailable"
		if d := s.currentDelta(tx); d != nil {
			if len(d.keys) == 0 {
				p.TailState, p.Ready = "empty", true
			} else {
				var timing QueryTiming
				if tail := visible.verifiedTail(ctx, tx, d, &timing); tail != nil {
					p.TailState, p.TailRows, p.Ready = timing.TailState, len(tail.rows), true
				}
			}
		}
		p.Tail = time.Since(start)
		return ctx.Err()
	})
	if err != nil {
		p.Ready = false
	}
	return p, err
}
