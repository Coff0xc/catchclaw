package stream

import (
	"cmp"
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

func (s *Store) Mark(signal SourceSignal) (Commit, error) {
	registered := slices.ContainsFunc(s.policy.Sources, func(source ingest.Source) bool {
		return source.Scope == s.scope && source.ID == signal.SourceID && supported(source.Schema)
	})
	if !registered || signal.At.IsZero() || signal.KnownAt.Before(signal.At) || strings.TrimSpace(signal.EvidenceRef) == "" ||
		(signal.State != "gap" && signal.State != "reconciled") {
		return Commit{}, fmt.Errorf("source marker requires a scoped source, ordered times and a witnessed gap or reconciliation")
	}
	signal.At, signal.KnownAt = signal.At.UTC(), signal.KnownAt.UTC()
	digest, err := evidence.HashValue(signal)
	if err != nil {
		return Commit{}, err
	}
	var commit Commit
	err = s.db.Update(func(tx *bolt.Tx) error {
		markers, meta := tx.Bucket(gapBucket), tx.Bucket(metaBucket)
		delta := pendingDelta(tx)
		if markers.Get([]byte(digest)) != nil {
			commit.Generation, commit.Replayed = meta.Sequence(), true
			return delta.publish(tx)
		}
		if err := putJSON(markers, []byte(digest), signal); err != nil {
			return err
		}
		// Coverage is always read from this generation, outside task blocks.
		commit.Generation, err = meta.NextSequence()
		if err != nil {
			return err
		}
		return delta.publish(tx)
	})
	return commit, err
}

func activeGaps(tx *bolt.Tx, at, knownAt time.Time) ([]SourceSignal, error) {
	newest := map[string]SourceSignal{}
	err := tx.Bucket(gapBucket).ForEach(func(_, raw []byte) error {
		var signal SourceSignal
		if err := json.Unmarshal(raw, &signal); err != nil {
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
