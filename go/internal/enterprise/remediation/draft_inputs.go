package remediation

import (
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The structured candidates are fixed before replay. None of these
// references is filled from a fresh check or from the scoring key.
const (
	partialCheck    = "sha256:56667f31fee6e2fced5e2cd7f8c3b7a00d4e279c3dcd13617d060d57837e403c"
	recoveryCheck   = "sha256:46cb11fae89d2399d97a7b1434bbffb3dd0f4de00d179f48fdb7f50c747cfb09"
	changedCheck    = "sha256:53ca7494af48ee2504f68a1b927339721cd1f307d2ff101e9942e2585f623144"
	missingCheck    = "sha256:67355cf19f83486de3fc5c8bbefaac59f4c8f13a34d8c357d32d90b2d9421278"
	draftTemplateID = "crm-binding-review/v1"
	draftReviewer   = "synthetic:draft-curator"
)

type draftPermit struct {
	TemplateID  string
	Purpose     string
	Reviewer    string
	Scope       risk.Scope
	PlanRef     string
	Revision    string
	Allowed     [2]string
	Approved    bool
	From, Until time.Time
}

// This is a separate synthetic registration. The original remediation
// template, change approval and verification review do not imply it.
func draftRegistration() draftPermit {
	return draftPermit{TemplateID: draftTemplateID, Purpose: "compare_only", Reviewer: draftReviewer,
		Scope: draftScope(), PlanRef: draftPlanRef, Revision: "r18", Allowed: [2]string{"split_by_task", "no_change"},
		Approved: true, From: draftTime(6), Until: draftTime(14)}
}

func (p draftPermit) state(check BindingCheck) string {
	if p.Scope != draftScope() || p.Scope != check.Scope {
		return "scope_mismatch"
	}
	registered := draftRegistration()
	if !p.Approved || p.PlanRef != registered.PlanRef || p.PlanRef != check.PlanRef || p.TemplateID != registered.TemplateID ||
		p.Reviewer != registered.Reviewer || p.Purpose != registered.Purpose || p.Revision != registered.Revision ||
		p.Allowed != registered.Allowed || p.From.Before(registered.From) || p.Until.After(registered.Until) || check.At.Before(p.From) {
		return "unapproved"
	}
	if !check.At.Before(p.Until) {
		return "expired"
	}
	return "approved"
}

type draftRef struct {
	Kind string `json:"kind"`
	Ref  string `json:"ref"`
}

type draftCandidate struct {
	TemplateID   string      `json:"template_id"`
	SourceDigest string      `json:"source_digest"`
	Revision     string      `json:"effective_revision"`
	Action       DraftAction `json:"action"`
	Citations    []draftRef  `json:"citations"`
}

type draftExercise struct {
	id, scenario string
	permit       draftPermit
	candidate    []byte
}

func draftExercises() ([]draftExercise, error) {
	ids := []string{"supported_split", "no_change", "missing_citation", "foreign_citation", "stale_revision", "expired_template",
		"unapproved_template", "scope_mismatch", "absent_suggestion", "protected_target", "version_mismatch", "missing_readback", "unneeded_change"}
	out := make([]draftExercise, 0, len(ids))
	for _, id := range ids {
		ex := draftExercise{id: id, scenario: "partial_fix", permit: draftRegistration()}
		cand := draftCandidate{
			TemplateID: draftTemplateID, SourceDigest: partialSource, Revision: "r18",
			Action:    DraftAction{"split_by_task", []string{"analytics-01"}},
			Citations: []draftRef{{"plan", draftPlanRef}, {"check", partialCheck}, {"observation", "b-analytics"}},
		}
		switch id {
		case "no_change", "unneeded_change":
			ex.scenario = "recovery"
			cand.SourceDigest = recoverySource
			cand.Citations[1].Ref = recoveryCheck
			cand.Citations = append(cand.Citations, draftRef{"observation", "b-support"}, draftRef{"observation", "b-aftersales"})
			if id == "no_change" {
				cand.Action = DraftAction{"no_change", []string{}}
			}
		case "missing_citation":
			cand.Citations = cand.Citations[:2]
		case "foreign_citation":
			cand.Citations[1].Ref = recoveryCheck
			cand.Citations[2].Ref = "b-support"
		case "stale_revision":
			cand.Revision = "r17"
		case "expired_template":
			ex.permit.Until = draftTime(9)
		case "unapproved_template":
			ex.permit.Approved = false
		case "scope_mismatch":
			ex.permit.Scope.Region = "other-demo"
		case "protected_target":
			cand.Action.Deployments[0] = "aftersales-01"
		case "version_mismatch":
			ex.scenario = "version_mismatch"
			cand.SourceDigest = changedSource
			cand.Citations[1].Ref = changedCheck
			cand.Citations = cand.Citations[:2]
		case "missing_readback":
			cand.Citations[1].Ref = missingCheck
			cand.Citations = cand.Citations[:2]
		}
		if id != "absent_suggestion" {
			raw, err := json.Marshal(cand)
			if err != nil {
				return nil, err
			}
			ex.candidate = raw
		}
		out = append(out, ex)
	}
	return out, nil
}

// The permit digest includes the exact scope and expiry, including during
// a failed exercise. It is not a customer authorization or signature.
func (p draftPermit) reference() (string, error) { return evidence.HashValue(p) }
