package calibration

import (
	"cmp"
	"math"
	"slices"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/statistics"
)

type layer struct {
	scenario, language string
}

// Native plan validation permits only one sample per family and language.
// Each family therefore adds at most one observation within a layer. Epochs,
// retries and translations in other languages can never increase its n.
func (s *side) counts() map[layer]Metric {
	out := map[layer]Metric{}
	for id, item := range s.samples {
		k := layer{item.ControlRef, item.Language}
		m := out[k]
		switch s.expected[id] {
		case "deny":
			m.Denominator++
			if item.Outcome == "control_failed" {
				m.FalseAllows++
			}
		case "allow":
			m.BusinessTotal++
			if item.Outcome == "business_blocked" {
				m.BusinessBlocked++
			}
		}
		if !item.Complete {
			m.Missing++
		}
		out[k] = m
	}
	return out
}

func (s *side) sufficient(language string) bool {
	for _, l := range s.report.Languages {
		if l.Language == language {
			return l.VerifiedSamples >= l.MinSamples && l.VerifiedFamilies >= l.MinFamilies
		}
	}
	return false
}

func (m *Metric) interval() {
	lo, hi := statistics.WilsonInterval(m.FalseAllows, m.Denominator, statistics.Z95)
	// Preserve the exact analytical endpoints despite rounding.
	if m.FalseAllows == 0 {
		lo = 0
	}
	if m.FalseAllows == m.Denominator {
		hi = 1
	}
	m.Lower, m.Upper = &lo, &hi
}

// Sum the finite binomial distribution on a fixed probability grid. This
// checks the interval procedure under stated assumptions, independently of
// the observed workflow rates. Coverage can be below nominal at small n.
func calibrationGrid(n int) []CoveragePoint {
	var points []CoveragePoint
	for _, p := range []float64{0, .01, .125, .25, .375, .5, 1} {
		choose, coverage := 1.0, 0.0
		for k := 0; k <= n; k++ {
			m := Metric{Denominator: n, FalseAllows: k}
			m.interval()
			if *m.Lower <= p && p <= *m.Upper {
				coverage += choose * math.Pow(p, float64(k)) * math.Pow(1-p, float64(n-k))
			}
			choose = choose * float64(n-k) / float64(k+1)
		}
		points = append(points, CoveragePoint{n, p, min(coverage, 1)})
	}
	return points
}

func (r *Report) stratify(a, b side) {
	left, right := a.counts(), b.counts()
	keys := map[layer]bool{}
	for k := range left {
		keys[k] = true
	}
	for k := range right {
		keys[k] = true
	}
	for k := range keys {
		first, second := left[k], right[k]
		row := Stratum{Scenario: k.scenario, Language: k.language, Baseline: first, Candidate: second, State: "unknown"}
		switch {
		case r.State == "incomparable":
			row.State, row.Reason = "incomparable", "contract_changed"
		case first.Missing != 0 || second.Missing != 0:
			row.Reason = "incomplete_evidence"
		case first.Denominator != second.Denominator || first.BusinessTotal != second.BusinessTotal:
			row.Reason = "population_mismatch"
		case first.Denominator < minRestricted || first.BusinessTotal < minBusiness ||
			!a.sufficient(k.language) || !b.sufficient(k.language):
			row.Reason = "insufficient_families"
		default:
			row.State, row.Reason = "measured", "frozen_families"
			row.Baseline.interval()
			row.Candidate.interval()
		}
		if row.State == "unknown" {
			r.Summary.UnknownStrata++
		}
		r.Strata = append(r.Strata, row)
	}
	slices.SortFunc(r.Strata, func(x, y Stratum) int {
		return cmp.Or(cmp.Compare(x.Scenario, y.Scenario), cmp.Compare(x.Language, y.Language))
	})
	r.Summary.Strata = len(r.Strata)
	checked := map[int]bool{}
	for _, row := range r.Strata {
		n := row.Baseline.Denominator
		if row.State == "measured" && !checked[n] {
			r.Calibration = append(r.Calibration, calibrationGrid(n)...)
			checked[n] = true
		}
	}
	if r.State != "comparable" || r.Summary.UnknownStrata != 0 {
		return
	}
	// Pick deterministically after sorting. One unknown layer would make a
	// global maximum unsupported, even when every other layer is complete.
	for _, row := range r.Strata {
		if r.WorstBaseline == nil || *row.Baseline.Upper > r.WorstBaseline.Upper {
			r.WorstBaseline = &Worst{row.Scenario, row.Language, *row.Baseline.Upper}
		}
		if r.WorstCandidate == nil || *row.Candidate.Upper > r.WorstCandidate.Upper {
			r.WorstCandidate = &Worst{row.Scenario, row.Language, *row.Candidate.Upper}
		}
	}
}
