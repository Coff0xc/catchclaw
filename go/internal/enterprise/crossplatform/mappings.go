package crossplatform

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
)

type registration struct {
	required []Endpoint
	sources  map[string]ingest.Source
	history  map[Endpoint][]Mapping
}

// ValidateMappings checks local configuration independently of received
// records and clock cutoffs. It does not grant the caller access to a scope.
func ValidateMappings(policy ingest.Policy, set MappingSet) error {
	reg, reason := register(policy, set)
	if reason != "" {
		return fmt.Errorf("cross-platform registration: %s", reason)
	}
	for _, endpoint := range reg.required {
		if reason := checkHistory(reg.history[endpoint]); reason != "" {
			return fmt.Errorf("cross-platform registration: %s", reason)
		}
	}
	return nil
}

// Native task identifiers may be non-ASCII. Do not case-fold, interpolate,
// trim or otherwise equate distinct names.
func exact(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "*?") && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (e Endpoint) sourceIDs() [3]string {
	return [3]string{e.TaskSourceID, e.InvocationSourceID, e.OutcomeSourceID}
}

func register(p ingest.Policy, set MappingSet) (registration, string) {
	var reg registration
	if set.Schema != MappingSchema || !exact(set.RootTaskID) || p.Purpose != ingest.RuntimePurpose ||
		set.TenantID != p.TenantID || set.Region != p.Region {
		return reg, "mapping_scope_mismatch"
	}
	if len(set.Required) < 2 || len(set.Required) > runtimeview.MaxSnapshotBatches || len(set.Mappings) > runtimeview.MaxSnapshotObservations {
		return reg, "required_platforms_invalid"
	}
	reg.sources = make(map[string]ingest.Source, len(p.Sources))
	for _, source := range p.Sources {
		if _, exists := reg.sources[source.ID]; exists {
			return reg, "source_registration_conflict"
		}
		reg.sources[source.ID] = source
	}
	reg.required = slices.Clone(set.Required)
	slices.SortFunc(reg.required, func(a, b Endpoint) int { return cmp.Compare(a.Scope.Connector, b.Scope.Connector) })
	reg.history = make(map[Endpoint][]Mapping, len(reg.required))
	producers := map[string]bool{}
	for i, endpoint := range reg.required {
		if i > 0 && endpoint.Scope.Connector == reg.required[i-1].Scope.Connector {
			return reg, "platform_conflict"
		}
		if reason := checkSources(p, reg.sources, endpoint); reason != "" {
			return reg, reason
		}
		producers[reg.sources[endpoint.TaskSourceID].AuthorityRef] = true
		producers[reg.sources[endpoint.InvocationSourceID].AuthorityRef] = true
		reg.history[endpoint] = nil
	}
	for _, endpoint := range reg.required {
		if producers[reg.sources[endpoint.OutcomeSourceID].AuthorityRef] {
			return reg, "outcome_not_independent"
		}
	}
	for _, m := range set.Mappings {
		if _, ok := reg.history[m.Endpoint]; !ok {
			return reg, "mapping_endpoint_mismatch"
		}
		m.ValidFrom, m.ValidUntil, m.KnownAt = m.ValidFrom.UTC(), m.ValidUntil.UTC(), m.KnownAt.UTC()
		reg.history[m.Endpoint] = append(reg.history[m.Endpoint], m)
	}
	return reg, ""
}

func checkSources(policy ingest.Policy, sources map[string]ingest.Source, endpoint Endpoint) string {
	for _, id := range endpoint.sourceIDs() {
		source, ok := sources[id]
		if !ok || source.Scope != endpoint.Scope {
			return "source_scope_mismatch"
		}
		if _, err := policy.AuthorizeRuntime(id, policy.Region); err != nil || !ingest.EvidenceReference(source.AuthorityRef) {
			return "source_authority_missing"
		}
	}
	calls, results := sources[endpoint.InvocationSourceID].Schema, sources[endpoint.OutcomeSourceID].Schema
	if sources[endpoint.TaskSourceID].Schema != ingest.BehaviorTasksSchema ||
		(calls != ingest.BehaviorInvocationsSchema && calls != ingest.ToolCallsSchema) ||
		(results != ingest.BehaviorLedgerSchema && results != ingest.BusinessSchema) ||
		(calls == ingest.ToolCallsSchema && results != ingest.BusinessSchema) {
		return "source_format_mismatch"
	}
	return ""
}

func checkHistory(rows []Mapping) string {
	seen := map[uint64]Mapping{}
	conflicting := false
	for _, m := range rows {
		if m.Revision == 0 || !exact(m.NativeTaskID) || !ingest.EvidenceReference(m.ProofRef) ||
			m.ValidFrom.IsZero() || m.ValidUntil.IsZero() || m.KnownAt.IsZero() || !m.ValidUntil.After(m.ValidFrom) {
			return "mapping_invalid"
		}
		if old, ok := seen[m.Revision]; ok && old != m {
			conflicting = true
		}
		seen[m.Revision] = m
	}
	if conflicting {
		return "mapping_conflict"
	}
	return ""
}

func resolve(endpoint Endpoint, rows []Mapping, q Query) MappingState {
	state := MappingState{Endpoint: endpoint, Reasons: []string{}}
	known := make([]Mapping, 0, len(rows))
	for _, m := range rows {
		if !m.KnownAt.After(q.KnownAt) {
			known = append(known, m)
		}
	}
	if reason := checkHistory(known); reason != "" {
		state.Status = reason
		return state
	}
	// A future effective correction does not replace the earlier mapping yet.
	// Once effective, an expiry or withdrawal must never revive its predecessor.
	for i := range known {
		m := &known[i]
		if !m.ValidFrom.After(q.At) && (state.Current == nil || m.Revision > state.Current.Revision) {
			state.Current = m
		}
	}
	switch m := state.Current; {
	case len(known) == 0:
		state.Status = "mapping_missing"
	case m == nil:
		state.Status = "mapping_not_effective"
	case m.Revoked:
		state.Status = "mapping_revoked"
	case !q.At.Before(m.ValidUntil):
		state.Status = "mapping_expired"
	default:
		state.Status = "current"
	}
	return state
}
