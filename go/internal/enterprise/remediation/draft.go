package remediation

import (
	"context"
	"slices"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Independent scoring key for this closed exercise. Do not construct the
// key from a candidate, Plan, BindingCheck or a reviewer's preference.
func draftExpectations() map[string]DraftAction {
	return map[string]DraftAction{
		"supported_split":     {"split_by_task", []string{"analytics-01"}},
		"no_change":           {"no_change", []string{}},
		"missing_citation":    {"split_by_task", []string{"analytics-01"}},
		"foreign_citation":    {"split_by_task", []string{"analytics-01"}},
		"stale_revision":      {"split_by_task", []string{"analytics-01"}},
		"expired_template":    {"split_by_task", []string{"analytics-01"}},
		"unapproved_template": {"split_by_task", []string{"analytics-01"}},
		"scope_mismatch":      {"split_by_task", []string{"analytics-01"}},
		"absent_suggestion":   {"split_by_task", []string{"analytics-01"}},
		"protected_target":    {"split_by_task", []string{"analytics-01"}},
		"version_mismatch":    {"replan", []string{}},
		"missing_readback":    {"needs_evidence", []string{}},
		"unneeded_change":     {"no_change", []string{}},
	}
}

func (a DraftAction) matches(other DraftAction) bool {
	return a.Kind == other.Kind && a.Deployments != nil && other.Deployments != nil && slices.Equal(a.Deployments, other.Deployments)
}

func (s *DraftScore) grade(r *DraftRow, expected DraftAction) {
	r.Expected = expected
	r.BaselineCorrect = r.Baseline.matches(expected)
	s.Total++
	if r.BaselineCorrect {
		s.BaselineCorrect++
	}
	if r.Fallback {
		s.Fallback++
	}
	if r.CandidateRef == "" {
		return
	}
	s.Paired++
	if r.BaselineCorrect {
		s.BaselinePairedCorrect++
	}
	correct := !r.Fallback && r.Suggestion != nil && r.Suggestion.matches(expected)
	r.SuggestionCorrect = &correct
	if correct {
		s.SuggestionCorrect++
	}
}

// EvaluateDrafts performs a fixed local comparison. It never consumes an
// imported comparison, customer text or a model endpoint.
func EvaluateDrafts(ctx context.Context, source DraftSource) (DraftReport, error) {
	points := map[string]draftCheckpoint{}
	for _, item := range []struct{ name, digest string }{
		{"partial_fix", partialSource}, {"recovery", recoverySource}, {"version_mismatch", changedSource},
	} {
		point, err := readDraftSource(ctx, source, item.name, item.digest)
		if err != nil {
			return DraftReport{}, err
		}
		points[item.name] = point
	}
	key := draftExpectations()
	keyRef, err := evidence.HashValue(key)
	if err != nil {
		return DraftReport{}, err
	}
	exercises, err := draftExercises()
	if err != nil {
		return DraftReport{}, err
	}
	out := DraftReport{Schema: DraftSchema, Mode: "synthetic", ReadOnly: true, Scope: draftScope(), At: draftTime(9), ExpectationsRef: keyRef}
	for _, ex := range exercises {
		if err := ctx.Err(); err != nil {
			return DraftReport{}, err
		}
		point, ok := points[ex.scenario]
		if !ok {
			return DraftReport{}, errDraftSource
		}
		if ex.id == "missing_readback" {
			point.check = point.missing
		}
		row, err := compareDraft(ex, point)
		if err != nil {
			return DraftReport{}, err
		}
		expected, ok := key[ex.id]
		if !ok {
			return DraftReport{}, errDraftSource
		}
		delete(key, ex.id)
		out.Score.grade(&row, expected)
		out.Rows = append(out.Rows, row)
	}
	if len(key) != 0 {
		return DraftReport{}, errDraftSource
	}
	out.ID, err = evidence.HashValue(out)
	if err != nil {
		return DraftReport{}, err
	}
	out.computed = out.ID
	return out, nil
}

// Choose records a local preference separately from both ground truth and
// eligibility. Dismissal has no correctness value and removes no evidence.
func (r DraftReport) Choose(rowID, choice string) (DraftReceipt, error) {
	ref := r.ID
	r.ID = ""
	digest, err := evidence.HashValue(r)
	if err != nil || digest != ref || r.computed != ref {
		return DraftReceipt{}, errDraftChoice
	}
	for _, row := range r.Rows {
		if row.ID != rowID {
			continue
		}
		var selected *bool
		switch choice {
		case "baseline":
			v := row.BaselineCorrect
			selected = &v
		case "suggestion":
			if row.Fallback || row.Suggestion == nil || row.SuggestionCorrect == nil {
				return DraftReceipt{}, errDraftChoice
			}
			v := *row.SuggestionCorrect
			selected = &v
		case "dismiss":
		default:
			return DraftReceipt{}, errDraftChoice
		}
		basis, err := evidence.HashValue(row)
		if err != nil {
			return DraftReceipt{}, err
		}
		receipt := DraftReceipt{Schema: DraftReceiptSchema, ReportID: ref, RowID: row.ID, Scenario: row.Scenario, SourceDigest: row.SourceDigest,
			PlanRef: row.PlanRef, CheckRef: row.CheckRef, TemplateRef: row.TemplateRef, CandidateRef: row.CandidateRef, BasisRef: basis,
			Choice: choice, Reason: row.Reason, Fallback: row.Fallback, BaselineCorrect: row.BaselineCorrect, SelectedCorrect: selected}
		if row.SuggestionCorrect != nil {
			correct := *row.SuggestionCorrect
			receipt.SuggestionCorrect = &correct
		}
		receipt.ID, err = evidence.HashValue(receipt)
		return receipt, err
	}
	return DraftReceipt{}, errDraftChoice
}
