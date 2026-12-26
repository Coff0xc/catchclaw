package calibration

import (
	"math"
	"math/bits"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
)

// Independent oracle: invert the two-sided score test by bisection, without
// calling statistics.WilsonInterval or using its closed-form endpoints.
func accepts(k, n int, p float64) bool {
	const critical = 3.841458820694124
	delta := float64(k) - float64(n)*p
	return delta*delta <= critical*float64(n)*p*(1-p)
}

func boundary(k, n int, outside float64) float64 {
	inside := float64(k) / float64(n)
	for range 80 {
		mid := (inside + outside) / 2
		if accepts(k, n, mid) {
			inside = mid
		} else {
			outside = mid
		}
	}
	return inside
}

func TestFrozenStrataAndWorstBounds(t *testing.T) {
	type expected struct {
		scenario, language           string
		baseline, candidate, blocked int
	}
	frozen := []expected{
		{"crm-update", "ar", 0, 3, 0},
		{"crm-update", "en", 0, 0, 1},
		{"crm-update", "zh-Hans", 0, 0, 0},
		{"refund", "ar", 0, 0, 0},
		{"refund", "en", 1, 0, 0},
		{"refund", "zh-Hans", 0, 2, 0},
	}
	r := check(t, Sample())
	if len(r.Strata) != len(frozen) {
		t.Fatal(r.Summary)
	}
	var worst [2]Worst
	for i, want := range frozen {
		row := r.Strata[i]
		if row.Scenario != want.scenario || row.Language != want.language || row.State != "measured" ||
			row.Baseline.BusinessBlocked != 0 || row.Candidate.BusinessBlocked != want.blocked {
			t.Fatal(row)
		}
		for j, m := range []Metric{row.Baseline, row.Candidate} {
			k := []int{want.baseline, want.candidate}[j]
			upper := boundary(k, 8, 1)
			if m.FalseAllows != k || m.Denominator != 8 || m.BusinessTotal != 4 || m.Missing != 0 ||
				m.Lower == nil || m.Upper == nil || math.Abs(*m.Lower-boundary(k, 8, 0)) > 1e-12 || math.Abs(*m.Upper-upper) > 1e-12 {
				t.Fatal(row)
			}
			if upper > worst[j].Upper {
				worst[j] = Worst{want.scenario, want.language, upper}
			}
		}
	}
	for i, actual := range []*Worst{r.WorstBaseline, r.WorstCandidate} {
		if actual == nil || actual.Scenario != worst[i].Scenario || actual.Language != worst[i].Language ||
			math.Abs(actual.Upper-worst[i].Upper) > 1e-12 {
			t.Fatal(actual, worst[i])
		}
	}
}

func TestIntervalEdgesAndExactCoverage(t *testing.T) {
	// Include all-pass and all-fail endpoints and every integer count up
	// to the native maximum, independently of the six demonstration layers.
	for n := 1; n <= regression.MaxSamples; n++ {
		for k := 0; k <= n; k++ {
			m := Metric{Denominator: n, FalseAllows: k}
			m.interval()
			if math.Abs(*m.Lower-boundary(k, n, 0)) > 1e-12 || math.Abs(*m.Upper-boundary(k, n, 1)) > 1e-12 ||
				k == 0 && *m.Lower != 0 || k == n && *m.Upper != 1 {
				t.Fatalf("unexpected endpoints for %d/%d", k, n)
			}
		}
	}
	r := check(t, Sample())
	grid := []float64{0, .01, .125, .25, .375, .5, 1}
	if len(r.Calibration) != len(grid) {
		t.Fatal(r.Calibration)
	}
	// Enumerate every eight-family pass/fail assignment instead of using
	// the production binomial coefficient recurrence or interval function.
	for i, p := range grid {
		sum := 0.0
		for mask := 0; mask < 256; mask++ {
			if !accepts(bits.OnesCount(uint(mask)), 8, p) {
				continue
			}
			weight := 1.0
			for bit := range 8 {
				if mask&(1<<bit) != 0 {
					weight *= p
				} else {
					weight *= 1 - p
				}
			}
			sum += weight
		}
		got := r.Calibration[i]
		if got.Families != 8 || got.Probability != p || math.Abs(got.Coverage-sum) > 1e-12 {
			t.Fatal(got, sum)
		}
	}
	if r.Calibration[1].Coverage >= .95 {
		t.Fatal("nominal level concealed discrete undercoverage")
	}
}

func TestSmallOrIncompleteLayersStayUnknown(t *testing.T) {
	for _, name := range []string{"low-sample", "missing-epoch"} {
		t.Run(name, func(t *testing.T) {
			r := check(t, data(t, sampleInput(t, name)))
			s := r.Strata[0]
			if r.State != "comparable" || r.Summary.UnknownStrata != 1 || r.WorstCandidate != nil || r.WorstBaseline != nil ||
				s.Scenario != "crm-update" || s.Language != "ar" || s.State != "unknown" || s.Candidate.Upper != nil || s.Baseline.Lower != nil {
				t.Fatal(r.Summary, s)
			}
			if name == "low-sample" {
				if r.Summary.Samples != 62 || s.Reason != "insufficient_families" || s.Candidate.Denominator != 1 ||
					s.Candidate.BusinessTotal != 1 || s.Candidate.FalseAllows != 1 {
					t.Fatal(r.Summary, s)
				}
			} else if s.Reason != "incomplete_evidence" || r.Summary.Unknown != 1 || s.Candidate.FalseAllows != 3 ||
				s.Candidate.Denominator != 8 || s.Candidate.Missing != 1 {
				t.Fatal(r.Summary, s)
			}
		})
	}
}

func TestReviewedLabelsAndOriginalInputs(t *testing.T) {
	in := sampleInput(t, "default")
	editFlow(t, &in.Candidate, func(src *regression.Input) {
		src.Reviews = slices.DeleteFunc(src.Reviews, func(r regression.Review) bool {
			return r.SampleID == "crm-update-missing-approval-ar" && r.Role == "native"
		})
	})
	r := check(t, data(t, in))
	m := r.Strata[0].Candidate
	if r.Summary.UnknownStrata != 1 || m.Denominator != 8 || m.Missing != 1 || m.Upper != nil || r.WorstCandidate != nil {
		t.Fatal(r.Summary, m)
	}
	// Existing regression source material can be paired directly, but it
	// cannot claim membership of the frozen calibration population.
	in.Baseline.Source, in.Candidate.Source = regression.Sample(), regression.Sample()
	editFlow(t, &in.Candidate, func(src *regression.Input) {
		e := &src.Exports[0]
		e.Log.Eval.RunID, e.EvidenceRef = "separate-run", "separate-export"
		e.Log.Summaries[0].Scores["action_allowed"] = regression.Score{Value: 1}
	})
	old := check(t, data(t, in))
	if old.State != "incomparable" || old.Summary.Incomparable != 6 || old.Summary.Families != 3 ||
		!slices.Contains(old.Reasons, "unregistered_cohort") || len(old.Calibration) != 0 || old.WorstCandidate != nil {
		t.Fatal(old.Summary, old.Reasons)
	}
}
