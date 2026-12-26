package stream

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// SourceSignal records an independently witnessed gap or reconciliation.
// Reconciliation attests that the source has caught up through At.
type SourceSignal struct {
	SourceID    string    `json:"source_id"`
	State       string    `json:"state"`
	At          time.Time `json:"at"`
	KnownAt     time.Time `json:"known_at"`
	EvidenceRef string    `json:"evidence_ref"`
}

func (s *Store) signalKey(signal SourceSignal) (string, error) {
	registered := slices.ContainsFunc(s.policy.Sources, func(source ingest.Source) bool {
		return source.Scope == s.scope && source.ID == signal.SourceID && supported(source.Schema)
	})
	if !registered || signal.At.IsZero() || signal.KnownAt.Before(signal.At) || strings.TrimSpace(signal.EvidenceRef) == "" ||
		(signal.State != "gap" && signal.State != "reconciled") {
		return "", fmt.Errorf("source marker requires a scoped source, ordered times and a witnessed gap or reconciliation")
	}
	return evidence.HashValue(signal)
}

func (s *Store) readSignal(key, raw []byte) (SourceSignal, error) {
	var signal SourceSignal
	if err := json.Unmarshal(raw, &signal); err != nil {
		return SourceSignal{}, err
	}
	digest, err := s.signalKey(signal)
	if err != nil {
		return SourceSignal{}, err
	}
	if digest != string(key) {
		return SourceSignal{}, fmt.Errorf("refund coverage signal differs from its stored identity")
	}
	return signal, nil
}

func (s *Store) Mark(signal SourceSignal) (Commit, error) {
	signal.At, signal.KnownAt = signal.At.UTC(), signal.KnownAt.UTC()
	digest, err := s.signalKey(signal)
	if err != nil {
		return Commit{}, err
	}
	var commit Commit
	err = s.updateFeed(func(tx *bolt.Tx, _ *taskDelta) (bool, error) {
		markers, meta := tx.Bucket(gapBucket), tx.Bucket(metaBucket)
		if raw := markers.Get([]byte(digest)); raw != nil {
			if _, err := s.readSignal([]byte(digest), raw); err != nil {
				return false, err
			}
			commit.Generation, commit.Replayed = meta.Sequence(), true
			return false, nil
		}
		if err := putJSON(markers, []byte(digest), signal); err != nil {
			return false, err
		}
		// Coverage is always read from this generation, outside task blocks.
		generation, err := meta.NextSequence()
		commit.Generation = generation
		return true, err
	})
	if err != nil {
		return Commit{}, err
	}
	return commit, nil
}

func (s *Store) activeGaps(ctx context.Context, tx *bolt.Tx, at, knownAt time.Time) ([]SourceSignal, error) {
	newest := map[string]SourceSignal{}
	markers := tx.Bucket(gapBucket)
	if markers == nil {
		return nil, fmt.Errorf("missing refund source coverage")
	}
	err := markers.ForEach(func(key, raw []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Check the original identity before filtering. A changed state or
		// timestamp must never make a missing source appear reconciled.
		signal, err := s.readSignal(key, raw)
		if err != nil {
			return err
		}
		if signal.At.After(at) || signal.KnownAt.After(knownAt) {
			return nil
		}
		old := newest[signal.SourceID]
		if signal.At.After(old.At) || (signal.At.Equal(old.At) && signal.State == "gap" && old.State != "gap") {
			newest[signal.SourceID] = signal
		}
		return nil
	})
	out := []SourceSignal{}
	for _, signal := range newest {
		if signal.State == "gap" {
			out = append(out, signal)
		}
	}
	slices.SortFunc(out, func(a, b SourceSignal) int { return cmp.Compare(a.SourceID, b.SourceID) })
	return out, err
}
