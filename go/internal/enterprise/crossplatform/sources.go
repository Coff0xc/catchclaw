package crossplatform

import (
	"bytes"
	"cmp"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
)

type sourceIndex struct {
	complete  bool
	states    map[string]runtimeview.SourceState
	visible   map[string][]runtimeview.ReceivedBatch
	conflicts map[string]bool
}

type identity struct {
	source, revision, event string
}

func indexSources(s runtimeview.Snapshot, q Query, selected []MappingState) sourceIndex {
	index := sourceIndex{complete: s.Complete, states: map[string]runtimeview.SourceState{},
		visible: map[string][]runtimeview.ReceivedBatch{}, conflicts: map[string]bool{}}
	for _, state := range s.Sources {
		index.states[state.SourceID] = state
	}
	since := map[string]time.Time{}
	for _, m := range selected {
		if m.Status == "current" {
			for _, id := range m.Endpoint.sourceIDs() {
				since[id] = m.Current.ValidFrom
			}
		}
	}
	// Check proof ownership before attributing either source. A collision
	// cannot be resolved by connector order or receipt time. Out-of-window,
	// inactive and unmapped sources cannot affect the selected evidence.
	owners := map[string]identity{}
	for _, received := range s.Batches {
		id := received.Batch.Run.SourceID
		if !index.states[id].Active || received.ReceivedAt.After(q.KnownAt) {
			continue
		}
		index.visible[id] = append(index.visible[id], received)
		start, ok := since[id]
		if !s.Complete || !ok {
			continue
		}
		for _, o := range received.Batch.Observations {
			if o.ObservedAt == nil || o.ObservedAt.Before(start) || o.ObservedAt.After(q.At) {
				continue
			}
			key := identity{id, o.Revision, o.ExternalEventID}
			if old, found := owners[o.ID]; found && key != old {
				index.conflicts[id] = true
				index.conflicts[old.source] = true
			}
			owners[o.ID] = key
		}
	}
	return index
}

type record struct {
	observation ingest.Observation
	proof       Citation
}

func (index sourceIndex) read(source ingest.Source, role string, state MappingState, at time.Time) (Coverage, []record) {
	current := index.states[source.ID]
	c := Coverage{Scope: source.Scope, SourceID: source.ID, Role: role, AuthorityRef: source.AuthorityRef,
		Active: current.Active, Reasons: []string{}}
	if !c.Active {
		c.Reasons = []string{"source_inactive"}
		return c, nil
	}
	c.Gap = current.Gap
	if c.Gap {
		c.Reasons = append(c.Reasons, "source_gap")
	}
	batches := index.visible[source.ID]
	if len(batches) == 0 {
		c.Reasons = append(c.Reasons, "source_unobserved")
		return c, nil
	}
	slices.SortFunc(batches, func(a, b runtimeview.ReceivedBatch) int { return cmp.Compare(a.Sequence, b.Sequence) })
	c.VisibleBatches = len(batches)
	c.LastReceivedAt = batches[len(batches)-1].ReceivedAt.UTC()
	if !index.complete {
		c.Reasons = append(c.Reasons, "snapshot_incomplete")
		return c, nil
	}
	if index.conflicts[source.ID] {
		c.Reasons = append(c.Reasons, "event_conflict")
		return c, nil
	}
	var records []record
	events := map[string]record{}
	seen := map[string]bool{}
	for i, received := range batches {
		if received.Sequence != uint64(i+1) || !completeBatch(received) {
			c.Reasons = append(c.Reasons, "source_incomplete")
			return c, nil
		}
		run := received.Batch.Run
		if role == "invocation" && run.Sampling != "all" && !slices.Contains(c.Reasons, "source_sampled") {
			c.Reasons = append(c.Reasons, "source_sampled")
		}
		if state.Status != "current" {
			continue
		}
		for _, o := range received.Batch.Observations {
			if o.ObservedAt == nil || o.ObservedAt.After(*run.EndedAt) || !exact(o.ExternalEventID) || o.Lineage.Identity != "external" {
				c.Reasons = append(c.Reasons, "observation_invalid")
				return c, nil
			}
			if o.ObservedAt.After(at) || o.ObservedAt.Before(state.Current.ValidFrom) {
				continue
			}
			// A repeated observation in another batch retains its earliest
			// receipt. A new proof of the same fact retains its own citation.
			row := record{o, Citation{Scope: source.Scope, SourceID: source.ID, Sequence: received.Sequence,
				SourceRunRef: run.RunID, ObservationRef: o.ID, Revision: o.Revision,
				At: o.ObservedAt.UTC(), KnownAt: received.ReceivedAt.UTC()}}
			old, exists := events[o.ExternalEventID]
			if exists && !sameRecord(old, row) {
				c.Reasons = append(c.Reasons, "event_conflict")
				return c, nil
			}
			if !seen[o.ID] {
				events[o.ExternalEventID] = row
				records = append(records, row)
				seen[o.ID] = true
			}
		}
	}
	c.Complete = len(c.Reasons) == 0
	return c, records
}

func completeBatch(r runtimeview.ReceivedBatch) bool {
	run := r.Batch.Run
	return run.Completeness == "complete" && len(run.Errors) == 0 && run.Page != nil &&
		run.Page.Number == 1 && run.Page.Total == 1 && (run.Mode == "full" || run.Mode == "delta") &&
		run.StartedAt != nil && run.EndedAt != nil && !run.StartedAt.IsZero() &&
		!run.EndedAt.Before(*run.StartedAt) && !run.EndedAt.After(r.ReceivedAt)
}

func sameRecord(a, b record) bool {
	return a.proof.At.Equal(b.proof.At) && a.observation.Kind == b.observation.Kind &&
		bytes.Equal(a.observation.Facts, b.observation.Facts)
}
