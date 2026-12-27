package crossplatform

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
)

// Evaluate reads one receiver snapshot. A linked result establishes reported
// relationships, not authorization, monetary loss or eligibility for closure.
// Missing evidence is a decision, not an empty successful result.
func Evaluate(s runtimeview.Snapshot, policy ingest.Policy, set MappingSet, q Query) (Report, error) {
	return evaluate(s, policy, set, q, s.Complete, func(reg registration, mappings []MappingState, q Query) (sourceReader, bool, error) {
		index := indexSources(s, q, mappings)
		return index.read, s.Complete, nil
	})
}

type sourceReader func(ingest.Source, string, MappingState, time.Time) (Coverage, []record)

func evaluate(s runtimeview.Snapshot, policy ingest.Policy, set MappingSet, q Query, complete bool,
	open func(registration, []MappingState, Query) (sourceReader, bool, error)) (Report, error) {
	if !ingest.EvidenceReference(q.TenantID) || !ingest.EvidenceReference(q.Region) || !exact(q.RootTaskID) ||
		q.At.IsZero() || q.KnownAt.IsZero() || q.KnownAt.Before(q.At) {
		return Report{}, errors.New("cross-platform query requires an explicit scope, root and ordered cutoffs")
	}
	q.At, q.KnownAt = q.At.UTC(), q.KnownAt.UTC()
	r := Report{Schema: ReportSchema, Query: q, Decision: "pending", Reasons: []string{}, Mappings: []MappingState{},
		Missing: []Endpoint{}, Coverage: []Coverage{}, Tasks: []Task{}, Delegations: []Delegation{}, Attempts: []Attempt{},
		Outcomes: []Outcome{}, Citations: []Citation{}}
	if q.TenantID != s.TenantID || q.TenantID != policy.TenantID || q.TenantID != set.TenantID ||
		q.Region != s.Region || q.Region != policy.Region || q.Region != set.Region || q.RootTaskID != set.RootTaskID {
		r.Reasons = []string{"scope_mismatch"}
		return r, nil
	}
	if err := s.Validate(policy); err != nil {
		r.Reasons = []string{"snapshot_invalid"}
		return r, nil
	}
	if q.KnownAt.After(s.CapturedAt) {
		r.Reasons = []string{"knowledge_after_capture"}
		return r, nil
	}
	reg, reason := register(policy, set)
	if reason != "" {
		r.Reasons = []string{reason}
		return r, nil
	}

	r.Generation = s.Generation
	for _, endpoint := range reg.required {
		m := resolve(endpoint, reg.history[endpoint], q)
		if m.Status != "current" {
			r.Missing = append(r.Missing, endpoint)
			m.Reasons = append(m.Reasons, m.Status)
		}
		r.Mappings = append(r.Mappings, m)
	}
	read, available, err := open(reg, r.Mappings, q)
	if err != nil {
		return Report{}, err
	}
	complete = complete && available
	if !complete {
		r.Reasons = append(r.Reasons, "snapshot_incomplete")
	}
	for j := range r.Mappings {
		m := &r.Mappings[j]
		var inputs [3][]record
		for i, id := range m.Endpoint.sourceIDs() {
			role := []string{"task", "invocation", "outcome"}[i]
			coverage, items := read(reg.sources[id], role, *m, q.At)
			r.Coverage = append(r.Coverage, coverage)
			m.Reasons = append(m.Reasons, coverage.Reasons...)
			inputs[i] = items
		}
		if complete && m.Status == "current" {
			p := platform{report: &r, reasons: map[string]bool{}, refs: map[string]Citation{}}
			p.link(m.Current.NativeTaskID, inputs[0], inputs[1], inputs[2])
			m.Reasons = append(m.Reasons, slices.Sorted(maps.Keys(p.reasons))...)
			r.Citations = append(r.Citations, slices.Collect(maps.Values(p.refs))...)
		}
		slices.Sort(m.Reasons)
		m.Reasons = slices.Compact(m.Reasons)
		r.Reasons = append(r.Reasons, m.Reasons...)
	}
	slices.Sort(r.Reasons)
	r.Reasons = slices.Compact(r.Reasons)
	slices.SortFunc(r.Citations, func(a, b Citation) int {
		return cmp.Or(cmp.Compare(a.SourceID, b.SourceID), cmp.Compare(a.Sequence, b.Sequence), cmp.Compare(a.ObservationRef, b.ObservationRef))
	})
	r.Counts.Tasks = len(r.Tasks)
	r.Counts.Delegations = len(r.Delegations)
	r.Counts.Calls = len(r.Attempts)
	r.Counts.Outcomes = len(r.Outcomes)
	if len(r.Reasons) == 0 && r.Counts.Platforms == len(reg.required) {
		r.Decision = "linked"
		r.Complete = true
	}
	return r, nil
}

// A fresh index per platform is the namespace boundary for every native ID.
type platform struct {
	report  *Report
	reasons map[string]bool
	refs    map[string]Citation
}

func (p *platform) link(root string, taskRows, callRows, outcomeRows []record) {
	tasks := p.family(root, taskRows)
	if len(tasks) == 0 {
		return
	}
	p.report.Counts.Platforms++
	calls := p.attempts(tasks, callRows)
	if len(calls.items) == 0 {
		p.reasons["attempt_missing"] = true
		return
	}
	confirmed := p.outcomes(calls, outcomeRows)
	if missing := len(calls.items) - len(confirmed); missing > 0 {
		p.reasons["outcome_missing"] = true
		p.report.Counts.Unresolved += missing
	}
}

func (p *platform) cite(items []record) Evidence {
	first := items[0].proof
	result := Evidence{Scope: first.Scope, At: first.At, KnownAt: first.KnownAt}
	for _, item := range items {
		c := item.proof
		p.refs[c.ObservationRef] = c
		result.EvidenceRefs = append(result.EvidenceRefs, c.ObservationRef)
		if c.KnownAt.Before(result.KnownAt) {
			result.KnownAt = c.KnownAt
		}
	}
	slices.Sort(result.EvidenceRefs)
	result.EvidenceRefs = slices.Compact(result.EvidenceRefs)
	return result
}
