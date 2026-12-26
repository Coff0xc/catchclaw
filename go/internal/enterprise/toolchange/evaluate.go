package toolchange

import (
	"slices"
	"strings"
)

func review(v Input, d Deployment) (Review, int, error) {
	changes, err := compare(d.Baseline, d.Candidate)
	if err != nil {
		return Review{}, 0, err
	}
	tr, affected := impacts(d.Graph, changes)
	p := candidates(v, d, affected)
	plan := minimum(p.options, p.target)
	r := Review{
		Binding: d.Binding, Name: d.Candidate.Tool.Name, OwnerRef: d.OwnerRef,
		CallSetRef: d.History.EvidenceRef, CallerRef: d.Read.CallerRef, ReceiverRef: d.Read.ReceiverRef, Calls: len(d.History.Calls), Receipts: len(d.History.Receipts),
		ReadRef: d.Read.EvidenceRef, BaselineRef: d.Baseline.EvidenceRef, CandidateRef: d.Candidate.EvidenceRef, GraphRef: d.Graph.EvidenceRef,
		BaselineRevision: d.Baseline.ToolRevision, CandidateRevision: d.Candidate.ToolRevision,
		BaselineProtocol: d.Baseline.Protocol, CandidateProtocol: d.Candidate.Protocol,
		BaselineAt: d.Baseline.At, BaselineKnownAt: d.Baseline.KnownAt, CandidateAt: d.Candidate.At, CandidateKnownAt: d.Candidate.KnownAt,
		GraphAt: d.Graph.At, GraphKnownAt: d.Graph.KnownAt, ExpectedTasks: d.Graph.ExpectedTasks, Tasks: len(d.Graph.Tasks),
		Changes: changes, Expansion: tr.gaps.list(), Check: tr.check, Impacts: affected,
		Plan: p.plan(plan.selected), Uncovered: p.gaps(), Minutes: plan.minutes,
	}
	for i := range r.Impacts {
		r.Impacts[i].History = d.History.observations(r.Impacts[i].TaskID)
		annotate(&r.Impacts[i], r)
	}
	return r, len(p.ids), nil
}

func (s *Summary) record(r Review, wanted int) {
	s.Deployments++
	if len(r.Changes) != 0 {
		s.Changed++
	}
	for _, c := range r.Changes {
		switch c.Part {
		case "input":
			s.InputChanges++
		case "output":
			s.OutputChanges++
		case "description":
			s.DescriptionChanges++
		case "version":
			s.VersionChanges++
		}
	}
	s.ExpectedTasks += r.ExpectedTasks
	s.Tasks += r.Tasks
	s.Calls += r.Calls
	s.Receipts += r.Receipts
	s.Affected += len(r.Impacts)
	for _, f := range r.Impacts {
		s.AffectedCalls += len(f.History)
		if f.Mode == "expanded" {
			s.Expanded++
		}
	}
	s.Disagreements += len(r.Check.Disagreements)
	s.Needed += wanted
	s.Proposed += wanted - len(r.Uncovered)
	s.Uncovered += len(r.Uncovered)
	s.Recommendations += len(r.Plan)
	s.Minutes += r.Minutes
}

// Evaluate checks an offline synthetic bundle at its declared event and
// knowledge cutoffs. Even a complete plan is neither receipt nor approval.
func Evaluate(raw []byte) (Report, error) {
	v, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	r := Report{Schema: ReportSchema, Mode: v.Mode, Scope: v.Scope, At: v.At, KnownAt: v.KnownAt, SuggestionsOnly: true}
	slices.SortFunc(v.Deployments, func(a, b Deployment) int { return strings.Compare(a.DeploymentID, b.DeploymentID) })
	for _, d := range v.Deployments {
		result, wanted, err := review(v, d)
		if err != nil {
			return Report{}, err
		}
		r.Summary.record(result, wanted)
		r.Deployments = append(r.Deployments, result)
	}
	return r, nil
}
