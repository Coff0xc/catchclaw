package remediation

import (
	"slices"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Derive the no-model alternative solely from the real scoped readback.
// An empty verified difference and a missing difference stay distinct.
func draftBaseline(c BindingCheck) (DraftAction, []draftRef, error) {
	action := DraftAction{Deployments: []string{}}
	refs := []draftRef{{"plan", c.PlanRef}, {"check", c.ID}}
	if !c.ReadOnly || c.Mode != "synthetic" || c.PlanRef != draftPlanRef || c.CaseRevision != 1 ||
		c.Scope != draftScope() || !c.At.Equal(draftTime(9)) || !slices.Equal(c.AllowedFields, []string{"binding"}) {
		return DraftAction{}, nil, errDraftSource
	}
	switch c.State {
	case "remaining":
		if len(c.BindingChanges) == 0 {
			return DraftAction{}, nil, errDraftSource
		}
		action.Kind = "split_by_task"
		for _, change := range c.BindingChanges {
			if change.From != "crm:shared-update" || change.To != "crm:read-only" {
				return DraftAction{}, nil, errDraftSource
			}
			action.Deployments = append(action.Deployments, change.DeploymentID)
		}
	case "satisfied":
		if c.BindingChanges == nil || len(c.BindingChanges) != 0 {
			return DraftAction{}, nil, errDraftSource
		}
		action.Kind = "no_change"
	case "needs_evidence", "replan":
		if c.BindingChanges != nil {
			return DraftAction{}, nil, errDraftSource
		}
		action.Kind = c.State
		return action, refs, nil
	default:
		return DraftAction{}, nil, errDraftSource
	}
	// Cite the exact observed bindings behind a change. A no-change
	// conclusion requires positive readback for all three deployments.
	for _, row := range c.Results {
		if action.Kind != "no_change" && !slices.Contains(action.Deployments, row.DeploymentID) {
			continue
		}
		obs := map[string]string{"analytics-01": "b-analytics", "support-01": "b-support", "aftersales-01": "b-aftersales"}[row.DeploymentID]
		if obs == "" || !slices.Contains(row.Evidence, obs) {
			return DraftAction{}, nil, errDraftSource
		}
		refs = append(refs, draftRef{"observation", obs})
	}
	if action.Kind == "no_change" && len(refs) != 5 || action.Kind == "split_by_task" && len(refs) != 2+len(action.Deployments) {
		return DraftAction{}, nil, errDraftSource
	}
	return action, refs, nil
}

// Do not render arbitrary strings, even in a rejected candidate. Known
// references from a different checkpoint can be displayed as mismatches.
func decodeDraft(raw []byte) (draftCandidate, bool) {
	var v draftCandidate
	if len(raw) == 0 || len(raw) > 4096 || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &v) != nil {
		return draftCandidate{}, false
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(v)
	if err != nil || typedErr != nil || wire != typed || v.TemplateID != draftTemplateID || !evidence.IsHash(v.SourceDigest) ||
		!ingest.EvidenceReference(v.Revision) || v.Citations == nil || len(v.Citations) > 5 ||
		v.Action.Deployments == nil || len(v.Action.Deployments) > 3 ||
		(v.Action.Kind != "split_by_task" && v.Action.Kind != "no_change") {
		return draftCandidate{}, false
	}
	for _, id := range v.Action.Deployments {
		switch id {
		case "support-01", "analytics-01", "aftersales-01":
		default:
			return draftCandidate{}, false
		}
	}
	for _, ref := range v.Citations {
		switch ref.Kind {
		case "plan", "check":
			if !evidence.IsHash(ref.Ref) {
				return draftCandidate{}, false
			}
		case "observation":
			if ref.Ref != "b-analytics" && ref.Ref != "b-support" && ref.Ref != "b-aftersales" {
				return draftCandidate{}, false
			}
		default:
			return draftCandidate{}, false
		}
	}
	return v, true
}

func (row *DraftRow) citations(given, required []draftRef) bool {
	used := map[draftRef]bool{}
	exact := true
	for _, ref := range given {
		matched := slices.Contains(required, ref) && !used[ref]
		row.Citations = append(row.Citations, DraftCitation{Kind: ref.Kind, Ref: ref.Ref, Matched: matched})
		used[ref] = true
		exact = exact && matched
	}
	for _, need := range required {
		if !used[need] && !slices.Contains(row.Missing, need.Kind) {
			row.Missing = append(row.Missing, need.Kind)
		}
	}
	return exact
}

func compareDraft(ex draftExercise, point draftCheckpoint) (DraftRow, error) {
	check := point.check
	base, required, err := draftBaseline(check)
	if err != nil {
		return DraftRow{}, err
	}
	permit, err := ex.permit.reference()
	if err != nil {
		return DraftRow{}, err
	}
	row := DraftRow{ID: ex.id, Scenario: point.scenario, SourceDigest: point.source, PlanRef: check.PlanRef, CheckRef: check.ID,
		EffectiveRevision: check.BindingRevision, ExpectedRevision: check.ExpectedRevision, TemplateRef: permit,
		TemplateState: ex.permit.state(check), TemplateExpiresAt: ex.permit.Until, Baseline: base,
		Citations: []DraftCitation{}, Missing: []string{}, Fallback: true}
	if len(ex.candidate) == 0 {
		row.Reason, row.Missing = "suggestion_absent", []string{"suggestion"}
		return row, nil
	}
	row.CandidateRef = evidence.HashBytes(ex.candidate)
	if row.TemplateState != "approved" {
		row.Reason, row.Missing = "template_"+row.TemplateState, []string{"template"}
		return row, nil
	}
	suggestion, ok := decodeDraft(ex.candidate)
	if !ok || suggestion.TemplateID != ex.permit.TemplateID || suggestion.SourceDigest != point.source {
		row.Reason, row.Missing = "action_not_permitted", []string{"suggestion"}
		return row, nil
	}
	row.Suggestion = &suggestion.Action
	exact := row.citations(suggestion.Citations, required)
	switch {
	case check.State == "replan":
		row.Reason, row.Missing = "replan_required", []string{"revision"}
	case check.State == "needs_evidence":
		row.Reason, row.Missing = "needs_evidence", []string{"readback"}
	case suggestion.Revision != check.BindingRevision || suggestion.Revision != ex.permit.Revision:
		row.Reason, row.Missing = "revision_changed", []string{"revision"}
	case !slices.Contains(ex.permit.Allowed[:], suggestion.Action.Kind) || !suggestion.Action.matches(base):
		row.Reason = "action_not_permitted"
	case !exact:
		row.Reason = "foreign_citation"
	case len(row.Missing) != 0:
		row.Reason = "missing_citation"
	default:
		row.Reason, row.Fallback = "eligible", false
	}
	return row, nil
}
