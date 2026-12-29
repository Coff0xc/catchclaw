package stream

import (
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"
)

// AppendTiming is optional, per-call telemetry owned by the caller. These
// elapsed intervals are disjoint and describe the batch's single managed
// transaction. Zero can denote an unentered phase or timer resolution.
type AppendTiming struct {
	Outcome   string        `json:"outcome"`
	Normalize time.Duration `json:"normalize_ns,omitempty"`
	Enter     time.Duration `json:"transaction_enter_ns,omitempty"`
	Metadata  time.Duration `json:"metadata_ns,omitempty"`
	Persist   time.Duration `json:"persist_ns,omitempty"`
	Publish   time.Duration `json:"publish_ns,omitempty"`
	Carry     time.Duration `json:"carry_ns,omitempty"`
	Finalize  time.Duration `json:"finalize_ns,omitempty"`

	// Only a successfully committed transaction publishes these statistics.
	// The elapsed counters are subsets of Finalize, which also covers
	// freelist preparation, growth, transaction close and bookkeeping.
	CommitStats *AppendCommitStats `json:"commit_stats,omitempty"`
}

// AppendCommitStats describes a single committed bbolt transaction. Write
// includes dirty-page handling, data and meta writes and synchronization. It
// is wall time, including any scheduling or lock delay during those operations.
type AppendCommitStats struct {
	Rebalance      time.Duration `json:"rebalance_ns,omitempty"`
	Spill          time.Duration `json:"spill_ns,omitempty"`
	Write          time.Duration `json:"write_ns,omitempty"`
	AllocatedPages int64         `json:"allocated_pages"`
	AllocatedBytes int64         `json:"allocated_bytes"`
	Writes         int64         `json:"write_calls"`
}

func (t *AppendTiming) start() time.Time {
	if t == nil {
		return time.Time{}
	}
	return time.Now()
}

func (s *Store) updateFeedWithTiming(apply func(*bolt.Tx, *taskDelta) (bool, error), timing *AppendTiming) error {
	if timing == nil {
		return s.updateFeed(apply)
	}
	start := time.Now()
	var finalizeStart time.Time
	var callbackErr error
	err := s.db.Update(func(tx *bolt.Tx) error {
		timing.Enter = time.Since(start)
		callbackErr = s.applyFeed(tx, apply, timing)
		if callbackErr == nil {
			// bbolt invokes this only after successful synchronization and
			// closing the transaction. Copy its own counters while they are
			// available, with no reads from a closed bucket or mmap value.
			tx.OnCommit(func() {
				stats := tx.Stats()
				timing.CommitStats = &AppendCommitStats{
					Rebalance: stats.GetRebalanceTime(), Spill: stats.GetSpillTime(), Write: stats.GetWriteTime(),
					AllocatedPages: stats.GetPageCount(), AllocatedBytes: stats.GetPageAlloc(), Writes: stats.GetWrite(),
				}
			})
		}
		finalizeStart = time.Now()
		return callbackErr
	})
	if finalizeStart.IsZero() {
		timing.Enter = time.Since(start)
		timing.Outcome = "begin_failed"
	} else {
		timing.Finalize = time.Since(finalizeStart)
		switch {
		case err == nil:
			timing.Outcome = "committed"
		case errors.Is(err, errRedelivery):
			timing.Outcome = "replayed"
		case callbackErr != nil:
			timing.Outcome = "rolled_back"
		default:
			timing.Outcome = "commit_failed"
		}
	}
	return deliveryUpdateError(err)
}
