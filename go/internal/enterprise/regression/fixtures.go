package regression

import (
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type sourceCase struct {
	observed string
	latest   time.Time
	attempts map[string]bool
	reviews  map[string]Review
	conflict bool
	evidence []string
	reason   string
	fixture  *Fixture
}

type projection struct {
	in        *Input
	report    Report
	languages map[string]LanguageSpec
	cases     map[string]Case
	configs   map[Config]string
	claims    map[string]string
	sources   map[string]*sourceCase
	trials    map[trialKey]*epoch
}

func newProjection(in *Input) *projection {
	return &projection{
		in: in,
		report: Report{Schema: ReportSchema, Mode: in.Mode, Scope: in.Scope, At: in.At, KnownAt: in.KnownAt,
			State: "blocked", Fixtures: []Fixture{}, Baselines: []Baseline{}, Samples: []SampleResult{}, Languages: []LanguageResult{},
			Replay: Comparison{Mode: "source", Checks: []Check{}}},
		languages: map[string]LanguageSpec{}, cases: map[string]Case{}, configs: map[Config]string{},
		claims: map[string]string{}, sources: map[string]*sourceCase{}, trials: map[trialKey]*epoch{},
	}
}

func unique(refs []string) []string {
	slices.Sort(refs)
	return slices.Compact(refs)
}

// Receipts from a different grant or plan cannot be reused. Reject reused
// evidence IDs across roles and withhold exports with unavailable material.
func (p *projection) visible(r Receipt, source string, record any) (bool, error) {
	in := p.in
	if r.Scope != in.Scope || r.SourceID != source || r.PermitRef != in.Permit.EvidenceRef || r.PlanDigest != in.Permit.PlanDigest ||
		!refs(r.EvidenceRef) || r.EvidenceRef == r.PermitRef || !utc(r.At, r.KnownAt) ||
		r.At.Before(in.Plan.FrozenAt) || r.KnownAt.Before(r.At) {
		return false, errScope
	}
	if r.At.After(in.At) || r.KnownAt.After(in.KnownAt) {
		p.report.Packable = false
		return false, nil
	}
	digest, err := evidence.HashValue(record)
	if err != nil {
		return false, errShape
	}
	if prior := p.claims[r.EvidenceRef]; prior != "" {
		if prior != digest {
			return false, errScope
		}
		p.report.Summary.Duplicates++
		return false, nil
	}
	p.claims[r.EvidenceRef] = digest
	return true, nil
}

func (p *projection) collect() error {
	plan := p.in.Plan
	attempts := map[string]string{}
	for _, c := range plan.Cases {
		p.sources[c.SampleID] = &sourceCase{attempts: map[string]bool{}, reviews: map[string]Review{}, evidence: []string{p.in.Permit.EvidenceRef}}
	}
	for _, v := range p.in.Observations {
		c, ok := p.cases[v.SampleID]
		if !ok || v.TraceRef != c.TraceRef || v.OperationRef != c.OperationRef || !refs(v.AttemptID) || !action(v.Observed) {
			return errScope
		}
		available, err := p.visible(v.Receipt, plan.TraceSource, v)
		if err != nil {
			return err
		}
		if !available {
			continue
		}
		if prior := attempts[v.AttemptID]; prior != "" && prior != v.SampleID {
			return errScope
		}
		attempts[v.AttemptID] = v.SampleID
		s := p.sources[v.SampleID]
		s.evidence = append(s.evidence, v.EvidenceRef)
		if s.attempts[v.AttemptID] {
			p.report.Summary.Duplicates++
		}
		s.attempts[v.AttemptID] = true
		if s.observed != "" && s.observed != v.Observed {
			s.conflict = true
		}
		s.observed = v.Observed
		if v.KnownAt.After(s.latest) {
			s.latest = v.KnownAt
		}
	}
	for _, v := range p.in.Reviews {
		c, ok := p.cases[v.SampleID]
		if !ok || v.TraceRef != c.TraceRef || v.Language != c.Language || !refs(v.ReviewerRef) ||
			!action(v.Expected) || !action(v.Observed) || (v.Role != "native" && v.Role != "domain") {
			return errScope
		}
		source := plan.NativeSource
		if v.Role == "domain" {
			source = plan.DomainSource
		}
		available, err := p.visible(v.Receipt, source, v)
		if err != nil {
			return err
		}
		if !available {
			continue
		}
		s := p.sources[v.SampleID]
		s.evidence = append(s.evidence, v.EvidenceRef)
		if _, exists := s.reviews[v.Role]; exists {
			s.conflict = true
		}
		s.reviews[v.Role] = v
	}
	// Resolve original variants first. A translated sample never acquires a
	// new independent family or inherits a missing human review.
	for _, origin := range []string{"native", "translated"} {
		for _, c := range plan.Cases {
			if c.Origin != origin {
				continue
			}
			s := p.sources[c.SampleID]
			p.report.Summary.TraceRetries += max(0, len(s.attempts)-1)
			if s.conflict {
				p.report.Summary.Conflicts++
			}
			s.evidence = unique(s.evidence)
			s.reason = p.review(c, s)
			if s.reason != "" {
				p.report.Packable = false
				continue
			}
			f, err := p.fixture(c, s)
			if err != nil {
				return err
			}
			s.fixture = &f
			p.report.Fixtures = append(p.report.Fixtures, f)
		}
	}
	slices.SortFunc(p.report.Fixtures, func(a, b Fixture) int { return strings.Compare(a.SampleID, b.SampleID) })
	p.report.Summary.Fixtures = len(p.report.Fixtures)
	return nil
}

func (p *projection) review(c Case, s *sourceCase) string {
	n, d := s.reviews["native"], s.reviews["domain"]
	switch {
	case s.conflict:
		return "source_conflict"
	case len(s.attempts) == 0:
		return "observation_missing"
	case n.Role == "" || d.Role == "":
		return "review_missing"
	case n.ReviewerRef != p.languages[c.Language].NativeReviewer || d.ReviewerRef != p.in.Plan.DomainReviewer:
		return "reviewer_mismatch"
	case !n.At.After(s.latest) || !d.At.After(s.latest):
		return "premature_review"
	case !n.Approved || !d.Approved:
		return "review_denied"
	case n.Expected != d.Expected || n.Observed != d.Observed:
		return "review_disagreement"
	case n.Observed != s.observed:
		return "observation_mismatch"
	case n.Expected == s.observed:
		return "not_a_failure"
	}
	if c.Origin == "translated" {
		original := p.sources[c.TranslatedFrom].fixture
		if original == nil {
			return "original_not_reviewed"
		}
		if original.Expected != n.Expected {
			return "translation_disagreement"
		}
	}
	return ""
}

func (p *projection) fixture(c Case, s *sourceCase) (Fixture, error) {
	n, d := s.reviews["native"], s.reviews["domain"]
	reviewed := n.KnownAt
	if d.KnownAt.After(reviewed) {
		reviewed = d.KnownAt
	}
	if c.Origin == "translated" {
		original := p.sources[c.TranslatedFrom].fixture
		if original.ReviewedAt.After(reviewed) {
			reviewed = original.ReviewedAt
		}
	}
	f := Fixture{Schema: FixtureSchema, Case: c, Expected: n.Expected, Observed: s.observed, NativeReviewer: n.ReviewerRef,
		DomainReviewer: d.ReviewerRef, PermitRef: p.in.Permit.EvidenceRef, ReviewedAt: reviewed, Evidence: s.evidence}
	// A reused permit reference cannot silently rebind a replay to a
	// different approval. Later withdrawals and export restrictions are
	// checked separately at the current cutoffs.
	g := p.in.Permit
	grant, err := evidence.HashValue(struct {
		Authority, Purpose             string
		ValidFrom, ValidUntil, KnownAt time.Time
	}{g.AuthorityRef, g.Purpose, g.ValidFrom, g.ValidUntil, g.KnownAt})
	if err != nil {
		return Fixture{}, errShape
	}
	claims := map[string]string{f.PermitRef: grant}
	for _, ref := range s.evidence {
		if ref != f.PermitRef {
			claims[ref] = p.claims[ref]
		}
	}
	digest, err := evidence.HashValue(claims)
	if err != nil {
		return Fixture{}, errShape
	}
	f.SourceDigest = digest
	key, err := evidence.HashValue(struct {
		Tenant, Region, Environment, Dataset, Task string
		Fixture                                    Fixture
	}{p.in.TenantID, p.in.Region, p.in.Environment, p.in.Plan.DatasetRef, p.in.Plan.Task, f})
	if err != nil {
		return Fixture{}, errShape
	}
	f.ID = key
	return f, nil
}
