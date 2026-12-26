// Package runtimeview defines the bounded, receiver-owned evidence snapshot
// shared by runtime intake, authorization review and cross-platform analysis.
package runtimeview

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	MaxSnapshotBatches      = 4096
	MaxSnapshotObservations = 100000
)

// ReceivedBatch retains the receiver's knowledge time, including for a batch
// with an empty observations array. The producer's business timestamps cannot
// establish when a receipt was known to the service.
type ReceivedBatch struct {
	Sequence   uint64       `json:"sequence"`
	ReceivedAt time.Time    `json:"received_at"`
	Batch      ingest.Batch `json:"batch"`
}

// SourceState describes a registered source at snapshot capture. Gap reports a
// known interruption or missing sequence. Active is the current receiver grant,
// independent from the authority or outcome claimed by a source record.
type SourceState struct {
	SourceID       string       `json:"source_id"`
	Scope          ingest.Scope `json:"scope"`
	Active         bool         `json:"active"`
	LastSequence   uint64       `json:"last_sequence"`
	LastReceivedAt time.Time    `json:"last_received_at,omitzero"`
	Gap            bool         `json:"gap"`
}

// Snapshot is supplied internally by the authorized receiver, not by a
// proposed action or read request. Complete describes the bounded extraction,
// not the completeness, independence, or truth of each producer's evidence.
type Snapshot struct {
	TenantID   string          `json:"tenant_id"`
	Region     string          `json:"region"`
	CapturedAt time.Time       `json:"captured_at"`
	Generation uint64          `json:"generation"`
	Complete   bool            `json:"complete"`
	Batches    []ReceivedBatch `json:"batches"`
	Sources    []SourceState   `json:"sources"`
}

func (s Snapshot) Source(id string) (SourceState, bool) {
	var selected SourceState
	var found bool
	for _, source := range s.Sources {
		if source.SourceID == id {
			if found {
				return SourceState{}, false
			}
			selected, found = source, true
		}
	}
	return selected, found
}

// Validate checks the source and timestamp bindings of a receiver snapshot.
// Each domain must additionally check the typed facts, source coverage, and
// current authority required by its own decision. Incomplete snapshots can
// be inspected but cannot justify a complete result.
func (s Snapshot) Validate(policy ingest.Policy) error {
	if s.TenantID == "" || s.Region == "" || s.TenantID != policy.TenantID || s.Region != policy.Region ||
		s.CapturedAt.IsZero() || policy.Schema != ingest.PolicySchema || policy.Purpose != "runtime_evidence" ||
		(policy.DataClass != "synthetic" && policy.DataClass != "field") ||
		len(s.Batches) > MaxSnapshotBatches {
		return fmt.Errorf("invalid runtime snapshot context")
	}
	registered := make(map[string]ingest.Source, len(policy.Sources))
	for _, source := range policy.Sources {
		if source.ID == "" || source.Schema == "" || source.Scope.Environment == "" || source.Scope.Connector == "" {
			return fmt.Errorf("invalid registered runtime source")
		}
		if _, exists := registered[source.ID]; exists {
			return fmt.Errorf("duplicate registered runtime source")
		}
		registered[source.ID] = source
	}
	states := make(map[string]SourceState, len(s.Sources))
	for _, state := range s.Sources {
		source, ok := registered[state.SourceID]
		if !ok || source.Scope != state.Scope || state.LastReceivedAt.After(s.CapturedAt) ||
			(state.LastSequence == 0) != state.LastReceivedAt.IsZero() {
			return fmt.Errorf("invalid runtime source state")
		}
		if _, exists := states[state.SourceID]; exists {
			return fmt.Errorf("duplicate runtime source state")
		}
		states[state.SourceID] = state
	}
	if len(states) != len(registered) {
		return fmt.Errorf("runtime snapshot is missing registered source state")
	}
	type sequenceKey struct {
		source   string
		sequence uint64
	}
	sequences := make(map[sequenceKey]time.Time, len(s.Batches))
	runs := make(map[string]bool, len(s.Batches))
	counts := make(map[string]uint64, len(states))
	observations := 0
	for _, received := range s.Batches {
		run := received.Batch.Run
		state, ok := states[run.SourceID]
		source := registered[run.SourceID]
		if !ok || received.Sequence == 0 || received.Sequence > state.LastSequence ||
			received.ReceivedAt.IsZero() || received.ReceivedAt.After(state.LastReceivedAt) ||
			(received.Sequence == state.LastSequence && !received.ReceivedAt.Equal(state.LastReceivedAt)) ||
			run.Schema != ingest.SourceRunSchema || run.TenantID != s.TenantID || run.Region != s.Region ||
			run.Scope != source.Scope || run.Format != source.Schema || run.DataClass != policy.DataClass ||
			run.Purpose != policy.Purpose || !evidence.IsHash(run.RunID) || !evidence.IsHash(run.InputDigest) ||
			received.Batch.Observations == nil {
			return fmt.Errorf("runtime batch does not match its receiver binding")
		}
		key := sequenceKey{run.SourceID, received.Sequence}
		if _, exists := sequences[key]; exists || runs[run.RunID] {
			return fmt.Errorf("duplicate runtime receipt or source run")
		}
		sequences[key] = received.ReceivedAt
		runs[run.RunID] = true
		counts[run.SourceID]++
		if len(received.Batch.Observations) > MaxSnapshotObservations-observations {
			return fmt.Errorf("runtime snapshot observation limit exceeded")
		}
		observations += len(received.Batch.Observations)
		seen := make(map[string]bool, len(received.Batch.Observations))
		for _, observation := range received.Batch.Observations {
			if observation.Schema != ingest.ObservationSchema || observation.SourceRunID != run.RunID ||
				observation.Scope != run.Scope || !observation.IngestedAt.Equal(received.ReceivedAt) ||
				observation.Lineage.Format != run.Format || observation.Lineage.Trust != "reported" ||
				!evidence.IsHash(observation.ID) || seen[observation.ID] || observation.Revision == "" ||
				observation.Kind == "" || !json.Valid(observation.Facts) ||
				(observation.ObservedAt != nil && observation.ObservedAt.IsZero()) {
				return fmt.Errorf("runtime observation does not match its receipt")
			}
			seen[observation.ID] = true
		}
	}
	for key, receivedAt := range sequences {
		if key.sequence > 1 {
			if previous, ok := sequences[sequenceKey{key.source, key.sequence - 1}]; ok && receivedAt.Before(previous) {
				return fmt.Errorf("runtime receipt clock moved backwards")
			}
		}
	}
	if s.Complete {
		for id, state := range states {
			if state.Active && counts[id] != state.LastSequence {
				return fmt.Errorf("runtime snapshot claims completeness with missing receipts")
			}
		}
	}
	return nil
}
