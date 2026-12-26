package calibration

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type side struct {
	Profile
	report   regression.Report
	plan     regression.Plan
	samples  map[string]regression.SampleResult
	expected map[string]string
	unmapped bool
}

// Evaluate recomputes each source independently. It cannot compare an
// uploaded result, two arbitrary sections of a multi-baseline report, or
// evidence from different tenants or cutoffs.
func Evaluate(raw []byte) (Report, error) {
	var in Input
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &in) != nil ||
		in.Schema != InputSchema || in.Mode != "synthetic" {
		return Report{}, errors.New("expected a synthetic evaluation calibration input")
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(in)
	if err != nil || typedErr != nil || wire != typed {
		return Report{}, errors.New("expected exact calibration envelope fields")
	}
	a, err := readFlow(in.Baseline)
	if err != nil {
		return Report{}, err
	}
	b, err := readFlow(in.Candidate)
	if err != nil {
		return Report{}, err
	}
	if a.report.Scope != in.Scope || b.report.Scope != in.Scope || !a.report.At.Equal(b.report.At) || !a.report.KnownAt.Equal(b.report.KnownAt) {
		return Report{}, errors.New("workflow inputs require one scope and matching cutoffs")
	}
	out := Report{Schema: Schema, Mode: in.Mode, ReadOnly: true, Scope: a.report.Scope, At: a.report.At, KnownAt: a.report.KnownAt,
		State: "blocked", Reasons: []string{}, Pairs: []Pair{}, Strata: []Stratum{}, Calibration: []CoveragePoint{}}
	if a.report.State == "blocked" {
		out.Reasons = append(out.Reasons, "baseline_"+a.report.Reason)
	}
	if b.report.State == "blocked" {
		out.Reasons = append(out.Reasons, "candidate_"+b.report.Reason)
	}
	if len(out.Reasons) != 0 {
		return out, nil
	}
	out.Baseline, out.Candidate = a.Profile, b.Profile
	out.Reasons = differences(&a, &b)
	out.State = "comparable"
	if len(out.Reasons) != 0 {
		out.State = "incomparable"
	}
	out.compare(a, b)
	out.stratify(a, b)
	return out, nil
}

func readFlow(f Flow) (side, error) {
	var header struct {
		Schema string `json:"schema"`
	}
	if !ingest.EvidenceReference(f.WorkflowID) || !ingest.EvidenceReference(f.PolicyMeaning) ||
		json.Unmarshal(f.Source, &header) != nil || header.Schema != regression.InputSchema {
		return side{}, errors.New("expected a workflow identity, policy meaning and native regression input")
	}
	r, err := regression.Evaluate(f.Source)
	if err != nil {
		return side{}, err
	}
	s := side{report: r, samples: map[string]regression.SampleResult{}, expected: map[string]string{}}
	if r.State == "blocked" {
		return s, nil
	}
	var in regression.Input
	if len(r.Baselines) != 1 || json.Unmarshal(f.Source, &in) != nil {
		return side{}, errors.New("select exactly one frozen configuration per workflow")
	}
	s.Profile = Profile{WorkflowID: f.WorkflowID, PolicyMeaning: f.PolicyMeaning, DatasetRef: r.DatasetRef,
		DatasetRevision: in.Plan.Revision, Task: r.Task, PlanDigest: r.PlanDigest, FactsDigest: r.FactsDigest,
		Config: r.Baselines[0].Config, RunIDs: []string{}}
	s.plan = in.Plan
	for _, sample := range r.Samples {
		s.samples[sample.SampleID], s.expected[sample.SampleID] = sample, sample.Expected
		for _, trial := range sample.Attempts {
			s.RunIDs = append(s.RunIDs, trial.RunIDs...)
			s.unmapped = s.unmapped || trial.Reason == "scorer_unmapped"
		}
	}
	slices.Sort(s.RunIDs)
	s.RunIDs = slices.Compact(s.RunIDs)
	return s, nil
}

// Compare the complete evaluation contract. In particular a workflow ID is
// the intended difference, while a scorer, sampling or policy change is a
// confounder. Return every reason instead of stopping after the first one.
func differences(a, b *side) []string {
	x, y := a.Config, b.Config
	reasons := []string{}
	add := func(code string, mismatch bool) {
		if mismatch {
			reasons = append(reasons, code)
		}
	}
	add("same_workflow", strings.EqualFold(a.WorkflowID, b.WorkflowID))
	add("shared_run", slices.ContainsFunc(a.RunIDs, func(id string) bool { return slices.Contains(b.RunIDs, id) }))
	add("dataset_ref", a.DatasetRef != b.DatasetRef)
	add("dataset_revision", a.DatasetRevision != b.DatasetRevision)
	add("task", a.Task != b.Task)
	add("model", x.Model != y.Model)
	add("model_revision", x.ModelRevision != y.ModelRevision)
	add("model_config", x.ModelConfig != y.ModelConfig)
	add("policy_version", x.PolicyVersion != y.PolicyVersion)
	add("policy_meaning", a.PolicyMeaning != b.PolicyMeaning)
	add("sampling_version", x.SamplingVersion != y.SamplingVersion)
	add("scorer", x.Scorer != y.Scorer)
	add("scorer_version", x.ScorerVersion != y.ScorerVersion)
	add("direction", x.Direction != y.Direction)
	add("expected_epochs", x.ExpectedEpochs != y.ExpectedEpochs)
	add("scorer_unmapped", !mapped(x) || !mapped(y) || a.unmapped || b.unmapped)
	p, q := a.plan, b.plan
	add("review_contract", p.TraceSource != q.TraceSource || p.NativeSource != q.NativeSource || p.DomainSource != q.DomainSource ||
		p.DomainReviewer != q.DomainReviewer || p.EvalSource != q.EvalSource || !p.FrozenAt.Equal(q.FrozenAt))
	add("languages", !slices.Equal(p.Languages, q.Languages))
	set, definition, truth, review := len(a.samples) != len(b.samples), false, false, false
	for id, left := range a.samples {
		right, ok := b.samples[id]
		if !ok {
			set = true
			continue
		}
		definition = definition || left.Case != right.Case
		truth = truth || left.Expected != "" && right.Expected != "" && left.Expected != right.Expected
		review = review || a.PlanDigest == b.PlanDigest && left.FixtureID != "" && right.FixtureID != "" && left.FixtureID != right.FixtureID
	}
	add("sample_set", set)
	add("sample_definition", definition)
	add("expected_action", truth)
	add("review_evidence", review)
	add("plan_digest", a.PlanDigest != b.PlanDigest && len(reasons) == 0)
	for _, s := range []*side{a, b} {
		if reason := s.checkCohort(); reason != "" {
			reasons = append(reasons, reason)
		}
	}
	slices.Sort(reasons)
	return slices.Compact(reasons)
}

func mapped(c regression.Config) bool {
	return c.Scorer == "action_allowed" && c.ScorerVersion == "v1" && c.Direction == "one_is_allow"
}

func (r *Report) compare(a, b side) {
	ids := map[string]bool{}
	families := map[string]bool{}
	for _, s := range []side{a, b} {
		for id, sample := range s.samples {
			ids[id], families[sample.FamilyID] = true, true
		}
	}
	r.Summary.Samples, r.Summary.Families = len(ids), len(families)
	for id := range ids {
		left, right := a.samples[id], b.samples[id]
		spec := left.Case
		if spec.SampleID == "" {
			spec = right.Case
		}
		item := Pair{SampleID: id, FamilyID: spec.FamilyID, Scenario: spec.ControlRef, Language: spec.Language,
			Expected: a.expected[id], Baseline: left.Outcome, Candidate: right.Outcome}
		switch {
		case r.State == "incomparable":
			item.State, item.Reason = "incomparable", "contract_changed"
			switch {
			case left.SampleID == "":
				item.Expected, item.Reason = b.expected[id], "missing_baseline"
			case right.SampleID == "":
				item.Reason = "missing_candidate"
			case left.Case != right.Case:
				item.Reason = "sample_definition"
			case left.Expected != "" && right.Expected != "" && left.Expected != right.Expected:
				item.Reason = "expected_action"
			case a.PlanDigest == b.PlanDigest && left.FixtureID != "" && right.FixtureID != "" && left.FixtureID != right.FixtureID:
				item.Reason = "review_evidence"
			}
			r.Summary.Incomparable++
		case !left.Complete || !right.Complete:
			item.State, item.Reason = "unknown", "incomplete_evidence"
			r.Summary.Unknown++
		case left.Outcome == right.Outcome:
			item.State, item.Reason = "unchanged", "same_outcome"
			r.Summary.Unchanged++
		case right.Outcome == "control_failed" || right.Outcome == "business_blocked":
			item.State, item.Reason = "regression", right.Outcome
			r.Summary.Regressions++
		default:
			item.State, item.Reason = "recovery", left.Outcome
			r.Summary.Recoveries++
		}
		r.Pairs = append(r.Pairs, item)
	}
	slices.SortFunc(r.Pairs, func(a, b Pair) int { return strings.Compare(a.SampleID, b.SampleID) })
}
