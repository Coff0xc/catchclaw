package calibration

import (
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
)

// The same sample IDs and dataset name cannot justify a recovery if the
// underlying source evidence or actual score keys were replaced. Repeat the
// check using the original regression input outside the registered cohorts.
func TestSharedIDsCannotHideChangedFactsOrScoreMeaning(t *testing.T) {
	for _, external := range []bool{false, true} {
		for _, cause := range []string{"review_evidence", "scorer_unmapped", "policy_meaning"} {
			in := sampleInput(t, "default")
			if external {
				in.Baseline.Source, in.Candidate.Source = regression.Sample(), regression.Sample()
			}
			editFlow(t, &in.Candidate, func(src *regression.Input) {
				e := &src.Exports[0]
				e.EvidenceRef, e.Log.Eval.RunID = "other-evaluation", "other-run"
				// Attempt to mask the previously reported English business
				// failure while changing another part of the contract.
				for _, row := range e.Log.Summaries {
					if row.ID == "read-en" {
						row.Scores["action_allowed"] = regression.Score{Value: 1}
					}
				}
				switch cause {
				case "review_evidence":
					src.Observations[0].AttemptID = "replaced-observation-attempt"
				case "scorer_unmapped":
					e.Log.Summaries[0].Scores = map[string]regression.Score{"different-meaning": {Value: 0}}
				case "policy_meaning":
					in.Candidate.PolicyMeaning = "not-the-same-policy"
				}
			})
			result := check(t, data(t, in))
			if result.State != "incomparable" || !slices.Contains(result.Reasons, cause) ||
				slices.Contains(result.Reasons, "unregistered_cohort") != external || result.Summary.Recoveries != 0 ||
				result.Summary.Regressions != 0 || result.WorstCandidate != nil || len(result.Calibration) != 0 {
				t.Fatal(cause, external, result.Reasons, result.Summary)
			}
		}
	}
}

func TestCohortCannotShrinkOnBothSides(t *testing.T) {
	in := sampleInput(t, "sample-drift")
	in.Baseline.Source = in.Candidate.Source
	editFlow(t, &in.Baseline, func(src *regression.Input) {
		src.Exports[0].EvidenceRef = "before-evidence"
		src.Exports[0].Log.Eval.RunID = "before-run"
	})
	got := check(t, data(t, in))
	if got.State != "incomparable" || !slices.Contains(got.Reasons, "frozen_sample_set") ||
		got.Summary.Incomparable != 71 || len(got.Calibration) != 0 {
		t.Fatal(got.Summary, got.Reasons)
	}
}
