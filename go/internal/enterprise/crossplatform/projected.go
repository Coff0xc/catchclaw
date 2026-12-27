package crossplatform

import (
	"cmp"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// ProjectedObservation retains the original witness and source receipt order.
// It does not carry any authorization or attribution conclusion.
type ProjectedObservation struct {
	Observation ingest.Observation `json:"observation"`
	Citation    Citation           `json:"citation"`
	Ordinal     uint32             `json:"ordinal"`
}

// ProjectedSource is one present-authority, receiver-known prefix and the
// observations in the selected effective-time range. PrefixComplete refers to
// receipt continuity and quality, independently of sampling or source gaps.
type ProjectedSource struct {
	VisibleBatches     int
	LastReceivedAt     time.Time
	NextReceivedAt     time.Time
	PrefixComplete     bool
	Sampled            bool
	InvalidObservation bool
	BudgetExceeded     bool
	Rows               []ProjectedObservation
}

// ProjectionReader is supplied only by the durable local receiver. It must
// prove the selected source prefix against original receipts before marking
// the projection ready and obey both query cutoffs and mapping validity.
type ProjectionReader func(ingest.Source, string, MappingState, Query) (ProjectedSource, error)

// ReceiptQuality extracts domain coverage checks without attributing actions.
// An invalid observation is relevant only when a mapping is current.
func ReceiptQuality(r runtimeview.ReceivedBatch) (complete, sampled, invalid bool) {
	complete = completeBatch(r)
	sampled = r.Batch.Run.Sampling != "all"
	for _, o := range r.Batch.Observations {
		if o.ObservedAt == nil || r.Batch.Run.EndedAt == nil || o.ObservedAt.After(*r.Batch.Run.EndedAt) ||
			!exact(o.ExternalEventID) || o.Lineage.Identity != "external" {
			invalid = true
		}
	}
	return
}

type projectedIndex struct {
	complete  bool
	states    map[string]runtimeview.SourceState
	sources   map[string]ProjectedSource
	conflicts map[string]bool
}

// EvaluateProjected uses exactly the same association and attribution rules
// as Evaluate. The input is receiver metadata, not a fabricated complete raw
// snapshot. A pending checkpoint or exhausted read budget prevents linking.
func EvaluateProjected(metadata runtimeview.Snapshot, policy ingest.Policy, set MappingSet, q Query, ready bool, read ProjectionReader) (Report, error) {
	if metadata.Complete || len(metadata.Batches) != 0 || read == nil {
		return Report{}, errors.New("invalid projected correlation input")
	}
	return evaluate(metadata, policy, set, q, ready, func(reg registration, mappings []MappingState, q Query) (sourceReader, bool, error) {
		index := projectedIndex{complete: ready, states: map[string]runtimeview.SourceState{}, sources: map[string]ProjectedSource{}, conflicts: map[string]bool{}}
		for _, state := range metadata.Sources {
			index.states[state.SourceID] = state
		}
		owners := map[string]identity{}
		for _, mapping := range mappings {
			for i, id := range mapping.Endpoint.sourceIDs() {
				state := index.states[id]
				if !state.Active {
					continue
				}
				role := []string{"task", "invocation", "outcome"}[i]
				data, err := read(reg.sources[id], role, mapping, q)
				if err != nil {
					return nil, false, err
				}
				if err := validateProjectedSource(reg.sources[id], state, mapping, q, data, ready); err != nil {
					return nil, false, err
				}
				if data.BudgetExceeded {
					index.complete = false
				}
				for _, row := range data.Rows {
					o := row.Observation
					key := identity{id, o.Revision, o.ExternalEventID}
					if old, found := owners[o.ID]; found && key != old {
						index.conflicts[id], index.conflicts[old.source] = true, true
					}
					owners[o.ID] = key
				}
				index.sources[id] = data
			}
		}
		return index.read, index.complete, nil
	})
}

func validateProjectedSource(source ingest.Source, state runtimeview.SourceState, mapping MappingState, q Query, p ProjectedSource, ready bool) error {
	if p.VisibleBatches < 0 || uint64(p.VisibleBatches) > state.LastSequence ||
		(p.VisibleBatches == 0) != p.LastReceivedAt.IsZero() || p.LastReceivedAt.After(q.KnownAt) ||
		uint64(p.VisibleBatches) == state.LastSequence && !p.LastReceivedAt.Equal(state.LastReceivedAt) ||
		mapping.Status != "current" && len(p.Rows) != 0 {
		return errors.New("invalid projected source prefix")
	}
	if ready && uint64(p.VisibleBatches) < state.LastSequence &&
		(p.NextReceivedAt.IsZero() || !p.NextReceivedAt.After(q.KnownAt) || p.NextReceivedAt.After(state.LastReceivedAt)) ||
		ready && uint64(p.VisibleBatches) == state.LastSequence && !p.NextReceivedAt.IsZero() {
		return errors.New("projected source prefix does not reach the receiver-known cutoff")
	}
	for _, item := range p.Rows {
		o, c := item.Observation, item.Citation
		if c.SourceID != source.ID || c.Scope != source.Scope || c.Sequence == 0 || c.Sequence > uint64(p.VisibleBatches) ||
			o.Scope != source.Scope || c.SourceRunRef != o.SourceRunID || c.ObservationRef != o.ID ||
			c.Revision != o.Revision || !evidence.IsHash(o.ID) || !evidence.IsHash(o.SourceRunID) ||
			o.ObservedAt == nil || !c.At.Equal(*o.ObservedAt) || !c.KnownAt.Equal(o.IngestedAt) ||
			c.KnownAt.After(q.KnownAt) || c.KnownAt.After(p.LastReceivedAt) || c.At.After(q.At) ||
			mapping.Current == nil || c.At.Before(mapping.Current.ValidFrom) || o.Lineage.Format != source.Schema {
			return errors.New("invalid projected observation")
		}
	}
	return nil
}

func (index projectedIndex) read(source ingest.Source, role string, mapping MappingState, at time.Time) (Coverage, []record) {
	current := index.states[source.ID]
	c := Coverage{Scope: source.Scope, SourceID: source.ID, Role: role, AuthorityRef: source.AuthorityRef, Active: current.Active, Reasons: []string{}}
	if !current.Active {
		c.Reasons = []string{"source_inactive"}
		return c, nil
	}
	c.Gap = current.Gap
	if c.Gap {
		c.Reasons = append(c.Reasons, "source_gap")
	}
	p := index.sources[source.ID]
	c.VisibleBatches, c.LastReceivedAt = p.VisibleBatches, p.LastReceivedAt.UTC()
	if p.VisibleBatches == 0 {
		c.Reasons = append(c.Reasons, "source_unobserved")
		if p.BudgetExceeded {
			c.Reasons = append(c.Reasons, "projection_budget")
		}
		return c, nil
	}
	if !index.complete {
		c.Reasons = append(c.Reasons, "snapshot_incomplete")
		if p.BudgetExceeded {
			c.Reasons = append(c.Reasons, "projection_budget")
		}
		return c, nil
	}
	if index.conflicts[source.ID] {
		c.Reasons = append(c.Reasons, "event_conflict")
		return c, nil
	}
	if !p.PrefixComplete {
		c.Reasons = append(c.Reasons, "source_incomplete")
		return c, nil
	}
	if role == "invocation" && p.Sampled {
		c.Reasons = append(c.Reasons, "source_sampled")
	}
	if mapping.Status == "current" && p.InvalidObservation {
		c.Reasons = append(c.Reasons, "observation_invalid")
		return c, nil
	}
	rows := slices.Clone(p.Rows)
	slices.SortFunc(rows, func(a, b ProjectedObservation) int {
		return cmp.Or(cmp.Compare(a.Citation.Sequence, b.Citation.Sequence), cmp.Compare(a.Ordinal, b.Ordinal))
	})
	events := map[string]record{}
	seen := map[string]bool{}
	var result []record
	for _, item := range rows {
		row := record{item.Observation, item.Citation}
		old, exists := events[row.observation.ExternalEventID]
		if exists && !sameRecord(old, row) {
			c.Reasons = append(c.Reasons, "event_conflict")
			return c, nil
		}
		if !seen[row.observation.ID] {
			events[row.observation.ExternalEventID] = row
			result = append(result, row)
			seen[row.observation.ID] = true
		}
	}
	c.Complete = len(c.Reasons) == 0
	return c, result
}
