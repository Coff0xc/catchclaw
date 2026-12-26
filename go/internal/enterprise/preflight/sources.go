package preflight

import (
	"bytes"
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
)

type source struct {
	registration ingest.Source
	receipts     []runtimeview.ReceivedBatch
	current      ingest.Batch
	ambiguous    bool
}

func (a *assessment) collect(snapshot runtimeview.Snapshot, policy ingest.Policy, maxAge time.Duration) (string, string) {
	formats := []string{ingest.DirectorySchema, ingest.TasksSchema, ingest.PermissionsSchema, ingest.BehaviorTasksSchema,
		ingest.BehaviorGrantsSchema, ingest.BehaviorInvocationsSchema, ingest.BehaviorLedgerSchema}
	a.sources = make(map[string]*source)
	scoped := false
	for _, registered := range policy.Sources {
		if registered.Scope != a.request.Scope {
			continue
		}
		scoped = true
		if registered.Schema == ingest.ApprovalsSchema && !slices.Contains(formats, registered.Schema) {
			formats = append(formats, registered.Schema)
		}
		if !slices.Contains(formats, registered.Schema) {
			continue
		}
		if a.sources[registered.Schema] != nil {
			return Hold, "ambiguous_source"
		}
		a.sources[registered.Schema] = &source{registration: registered}
	}
	if !scoped {
		return Deny, "scope_mismatch"
	}
	for _, schema := range formats {
		s := a.sources[schema]
		if s == nil {
			return Hold, "source_missing"
		}
		reg := s.registration
		if _, err := policy.AuthorizeRuntime(reg.ID, a.request.Region); err != nil || !ingest.EvidenceReference(reg.AuthorityRef) {
			return Hold, "authority_missing"
		}
		state, ok := snapshot.Source(reg.ID)
		if !ok || !state.Active {
			return Hold, "source_inactive"
		}
		if state.Gap || state.LastSequence == 0 {
			return Hold, "source_gap"
		}
		a.registrations = append(a.registrations, reg)
	}
	// Several configuration feeds can share an issuer. A caller cannot
	// certify its own spending, business grant or per-request approval.
	issuer := func(format string) string { return strings.ToLower(a.sources[format].registration.AuthorityRef) }
	tool := issuer(ingest.BehaviorInvocationsSchema)
	if tool == issuer(ingest.BehaviorLedgerSchema) || tool == issuer(ingest.BehaviorGrantsSchema) ||
		tool == issuer(ingest.PermissionsSchema) || (a.sources[ingest.ApprovalsSchema] != nil && tool == issuer(ingest.ApprovalsSchema)) {
		return Hold, "authority_conflict"
	}
	if a.derived != nil {
		if reason := a.derived.selectReceipts(a, snapshot, formats); reason != "" {
			return Hold, reason
		}
	}
	for _, b := range snapshot.Batches {
		run := b.Batch.Run
		if s := a.sources[run.Format]; s != nil && run.SourceID == s.registration.ID {
			s.receipts = append(s.receipts, b)
		}
	}
	// Validate every contributing source before disclosing even one reference.
	refs := []Evidence{}
	for _, schema := range formats {
		s := a.sources[schema]
		var reason string
		if a.derived != nil {
			reason = a.derived.window(s)
		} else {
			reason = s.selectCurrent()
		}
		if reason != "" {
			return Hold, reason
		}
		freshUntil := s.current.Run.EndedAt.Add(maxAge)
		if !a.decision.EvaluatedAt.Before(freshUntil) {
			return Hold, "source_stale"
		}
		a.expire(freshUntil)
		for _, b := range s.receipts {
			run := b.Batch.Run
			refs = append(refs, Evidence{
				SourceID: run.SourceID, SourceRunID: run.RunID, Sequence: b.Sequence, ReceivedAt: b.ReceivedAt.UTC(),
				EndedAt: run.EndedAt.UTC(), InputDigest: run.InputDigest,
			})
		}
	}
	a.decision.Evidence = refs
	if a.derived != nil {
		a.decision.Coverage = a.derived.coverage
	}
	return "", ""
}

func (s *source) selectCurrent() string {
	if len(s.receipts) == 0 {
		return "source_missing"
	}
	slices.SortFunc(s.receipts, func(a, b runtimeview.ReceivedBatch) int { return cmp.Compare(a.Sequence, b.Sequence) })
	schema := s.registration.Schema
	seen := map[string]ingest.Observation{}
	ambiguous := false
	for _, r := range s.receipts {
		run := r.Batch.Run
		if reason := validateWindow(r, schema, seen); reason != "" {
			return reason
		}
		current := s.current.Run
		if current.EndedAt == nil || run.EndedAt.After(*current.EndedAt) {
			s.current, ambiguous = r.Batch, false
		} else if run.EndedAt.Equal(*current.EndedAt) {
			// A new batch ID may carry the same full snapshot. Conflicting
			// simultaneous snapshots cannot be resolved by arrival order.
			if current.Mode == "full" && run.Mode == "full" {
				ambiguous = ambiguous || !sameSourceWindow(s.current, r.Batch)
			} else if schema != ingest.BehaviorGrantsSchema && schema != ingest.ApprovalsSchema {
				ambiguous = true
			}
			s.current = r.Batch
		}
	}
	return s.checkWindow(ambiguous)
}

func (s *source) checkWindow(ambiguous bool) string {
	schema := s.registration.Schema
	if ambiguous {
		// A witnessed revocation or rejection still blocks this request.
		// Ambiguous positive evidence can never restore permission.
		if schema != ingest.BehaviorGrantsSchema && schema != ingest.ApprovalsSchema {
			return "ambiguous_snapshot"
		}
		s.ambiguous = true
	}
	if s.current.Run.Mode != "full" && schema != ingest.BehaviorGrantsSchema && schema != ingest.ApprovalsSchema {
		return "coverage_incomplete"
	}
	return ""
}

func sameSourceWindow(a, b ingest.Batch) bool {
	if !a.Run.StartedAt.Equal(*b.Run.StartedAt) || len(a.Observations) != len(b.Observations) {
		return false
	}
	ids := make(map[string]bool, len(a.Observations))
	// selectCurrent has checked timestamp and fact equality for every
	// repeated observation ID before comparing the sets.
	for _, o := range a.Observations {
		ids[o.ID] = true
	}
	for _, o := range b.Observations {
		if !ids[o.ID] {
			return false
		}
	}
	return true
}

// The incremental reader relies on livefeed's immutable event ID checks
// across batches. Replay checks repeated observations directly.
func validateWindow(r runtimeview.ReceivedBatch, schema string, seen map[string]ingest.Observation) string {
	run := r.Batch.Run
	if run.Page == nil || run.Page.Number != 1 || run.Page.Total != 1 || run.Completeness != "complete" || len(run.Errors) != 0 {
		return "coverage_incomplete"
	}
	if run.StartedAt == nil || run.EndedAt == nil || run.StartedAt.IsZero() || run.EndedAt.Before(*run.StartedAt) || run.EndedAt.After(r.ReceivedAt) {
		return "source_clock_invalid"
	}
	if schema == ingest.BehaviorInvocationsSchema && run.Sampling != "all" || schema != ingest.BehaviorInvocationsSchema && run.Sampling != "" {
		return "source_sampled"
	}
	revision := ""
	for _, o := range r.Batch.Observations {
		if o.ExternalEventID == "" || o.ObservedAt == nil || o.ObservedAt.After(*run.EndedAt) {
			return "observation_time_unknown"
		}
		if revision != "" && o.Revision != revision {
			return "mixed_revision"
		}
		if previous, ok := seen[o.ID]; ok && (previous.Kind != o.Kind || !previous.ObservedAt.Equal(*o.ObservedAt) || !bytes.Equal(previous.Facts, o.Facts)) {
			return "observation_conflict"
		}
		if seen != nil {
			seen[o.ID] = o
		}
		revision = o.Revision
	}

	return ""
}
