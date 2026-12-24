package workbench

import (
	"fmt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

func ingressReview(a Artifact, v perimeter.Verification) ([]entry, error) {
	c := v.Change
	if a.digest != "" && (!validIngress(v.Baseline) || !validIngress(v.Readback) || !v.ConsistentDecision() ||
		!v.Baseline.At.Before(c.AppliedAt) || v.Baseline.KnownAt.After(c.AppliedAt) || !c.AppliedAt.Before(v.Readback.At) ||
		(v.FollowUp != nil && (!validIngress(*v.FollowUp) || !v.Readback.At.Before(v.FollowUp.At) || v.FollowUp.KnownAt.Before(v.Readback.KnownAt)))) {
		return nil, fmt.Errorf("inconsistent ingress evidence or review cutoffs")
	}
	scope := scoped(c.TenantID, c.Region, c.Scope)
	valid := func(r perimeter.Report) bool {
		return r.Schema == "catchclaw.ingress-risk/v1" && scoped(r.TenantID, r.Region, r.Scope) == scope &&
			len(r.Findings) == 1 && r.Findings[0].EndpointID == c.EndpointID
	}
	if c.Schema != perimeter.IngressChangeSchema || !c.Valid() || !valid(v.Baseline) || !valid(v.Readback) || (v.FollowUp != nil && !valid(*v.FollowUp)) {
		return nil, fmt.Errorf("ingress review report has an inconsistent scope or case identity")
	}
	r := v.Readback
	var follow string
	if v.FollowUp != nil {
		r, follow = *v.FollowUp, v.FollowUp.Findings[0].Decision
	}
	row := ingressEntry(a, r, r.Findings[0])
	row.owner = ""
	if asset := v.Baseline.Findings[0].Asset; asset != nil && asset.IngressBinding == c.IngressBinding {
		row.owner = asset.OwnerRef
	}
	row.key.Binding, row.key.Route = c.BindingID, c.RouteRef
	row.event.Decision = v.Decision
	row.event.Reasons = append([]string{v.Reason}, row.event.Reasons...)
	row.event.fact("expected_revision", c.ExpectedRevision)
	checks := make([]Check, 0, len(v.BusinessChecks))
	for _, check := range v.BusinessChecks {
		item := Check{Label: check.Profile, State: check.State, Reason: check.Reason}
		if check.Evidence != nil {
			ref := reference(*check.Evidence)
			item.Evidence = &ref
		}
		checks = append(checks, item)
	}
	row.event.Review = &Review{v.CaseID, c.ChangeRef, c.AppliedAt, v.Baseline.Findings[0].Decision,
		v.Readback.Findings[0].Decision, follow, v.CloseRecommended, checks}
	return []entry{row}, nil
}

func supplyReview(a Artifact, v supply.Verification) ([]entry, error) {
	c := v.Change
	if a.digest != "" && (!validSupply(v.Baseline) || !validSupply(v.Readback) || !v.ConsistentDecision() ||
		!v.Baseline.At.Before(c.AppliedAt) || v.Baseline.KnownAt.After(c.AppliedAt) || !c.AppliedAt.Before(v.Readback.At) ||
		(v.FollowUp != nil && (!validSupply(*v.FollowUp) || !v.Readback.At.Before(v.FollowUp.At) || v.FollowUp.KnownAt.Before(v.Readback.KnownAt)))) {
		return nil, fmt.Errorf("inconsistent supplier evidence or review cutoffs")
	}
	scope := scoped(c.TenantID, c.Region, c.Scope)
	valid := func(r supply.Report) bool {
		return r.Schema == "catchclaw.supply-risk/v1" && scoped(r.TenantID, r.Region, r.Scope) == scope &&
			len(r.Findings) == 1 && r.Findings[0].SupplySlot == c.SupplySlot && r.Findings[0].AdvisoryID == c.AdvisoryID
	}
	if c.Schema != supply.ChangeSchema || !c.SupplyBinding.Valid() || !c.SupplyComponent.Valid() || !valid(v.Baseline) || !valid(v.Readback) || (v.FollowUp != nil && !valid(*v.FollowUp)) {
		return nil, fmt.Errorf("supply review report has an inconsistent scope or case identity")
	}
	r := v.Readback
	var follow string
	if v.FollowUp != nil {
		r, follow = *v.FollowUp, v.FollowUp.Findings[0].Decision
	}
	row := supplyEntry(a, r, r.Findings[0])
	row.owner = ""
	if dep := v.Baseline.Findings[0].Dependency; dep != nil && dep.SupplyBinding == c.SupplyBinding && dep.SupplyComponent == c.SupplyComponent {
		row.owner = dep.OwnerRef
	}
	row.key.Binding, row.key.Origin = c.BindingID, c.SupplyComponent
	row.event.Decision = v.Decision
	row.event.Reasons = append([]string{v.Reason}, row.event.Reasons...)
	row.event.fact("expected_revision", c.ExpectedRevision)
	row.event.fact("expected_version", c.ExpectedVersion)
	check := Check{Label: c.BusinessCheck, State: v.Business.Outcome, Reason: v.Business.Reason}
	if check.State == "" {
		check.State = "needs_evidence"
	}
	if v.Business.Evidence != nil {
		ref := reference(*v.Business.Evidence)
		check.Evidence = &ref
	}
	row.event.Review = &Review{v.CaseID, c.ChangeRef, c.AppliedAt, v.Baseline.Findings[0].Decision,
		v.Readback.Findings[0].Decision, follow, v.CloseRecommended, []Check{check}}
	return []entry{row}, nil
}
