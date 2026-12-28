package workbench

import (
	"fmt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

func ingressReview(a Artifact, v perimeter.Verification) ([]entry, error) {
	c := v.Change
	if !validIngress(v.Baseline) || !validIngress(v.Readback) || !v.ConsistentDecision() ||
		!sameRegistrations(v.Baseline.Coverage, v.Readback.Coverage) ||
		!validBusinessSource(v.BusinessSource, v.Readback.Coverage, v.Readback.Findings[0].Evidence, v.Readback.At, v.Readback.MaxAgeMS,
			v.BusinessChecks[0].Evidence, v.BusinessChecks[1].Evidence) ||
		v.Baseline.MaxAgeMS != v.Readback.MaxAgeMS ||
		!v.Baseline.At.Before(c.AppliedAt) || v.Baseline.KnownAt.After(c.AppliedAt) || !c.AppliedAt.Before(v.Readback.At) ||
		(v.FollowUp != nil && (!validIngress(*v.FollowUp) || !sameRegistrations(v.Readback.Coverage, v.FollowUp.Coverage) ||
			v.FollowUp.MaxAgeMS != v.Readback.MaxAgeMS || !v.Readback.At.Before(v.FollowUp.At) || v.FollowUp.KnownAt.Before(v.Readback.KnownAt))) {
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
	// The change identifies the case, not who owns it now. A failed
	// comparison can contain an unrelated replacement's inventory.
	before := v.Baseline.Findings[0].Asset
	matched := func(f perimeter.Finding) bool {
		asset := f.Asset
		return asset != nil && asset.IngressBinding == c.IngressBinding && before != nil && before.IngressBinding == c.IngressBinding &&
			asset.DeploymentID == before.DeploymentID && asset.AssetRef == before.AssetRef && asset.Protocol == before.Protocol
	}
	if !matched(r.Findings[0]) {
		row.owner = ""
	}
	row.key.Binding, row.key.Route = c.BindingID, c.RouteRef
	row.event.Decision = v.Decision
	row.event.Reasons = append([]string{v.Reason}, row.event.Reasons...)
	row.event.fact("expected_revision", c.ExpectedRevision)
	checks := make([]Check, 0, len(v.BusinessChecks))
	var business []sourceview.Citation
	for _, check := range v.BusinessChecks {
		item := Check{Label: check.Profile, State: check.State, Reason: check.Reason}
		if check.Evidence != nil {
			ref := reference(*check.Evidence)
			item.Evidence = &ref
			business = append(business, *check.Evidence)
		}
		checks = append(checks, item)
	}
	row.event.Review = &Review{v.CaseID, c.ChangeRef, c.AppliedAt, v.Baseline.Findings[0].Decision,
		v.Readback.Findings[0].Decision, follow, v.CloseRecommended, checks}
	baselineEntry := ingressEntry(a, v.Baseline, v.Baseline.Findings[0])
	readbackEntry := ingressEntry(a, v.Readback, v.Readback.Findings[0])
	row.attachReview(baselineEntry, readbackEntry)
	row.attachReviewCheckpoints(baselineEntry, readbackEntry, reviewCheckpointBindings{
		baseline: matched(v.Baseline.Findings[0]), readback: matched(v.Readback.Findings[0]), latest: matched(r.Findings[0]),
	}, v.BusinessSource, business)
	return []entry{row}, nil
}

func supplyReview(a Artifact, v supply.Verification) ([]entry, error) {
	c := v.Change
	if !validSupply(v.Baseline) || !validSupply(v.Readback) || !v.ConsistentDecision() ||
		!sameRegistrations(v.Baseline.Coverage, v.Readback.Coverage) ||
		!validBusinessSource(v.Business.Coverage, v.Readback.Coverage, v.Readback.Findings[0].Evidence, v.Readback.At, v.Readback.MaxAgeMS, v.Business.Evidence) ||
		v.Baseline.MaxAgeMS != v.Readback.MaxAgeMS ||
		!v.Baseline.At.Before(c.AppliedAt) || v.Baseline.KnownAt.After(c.AppliedAt) || !c.AppliedAt.Before(v.Readback.At) ||
		(v.FollowUp != nil && (!validSupply(*v.FollowUp) || !sameRegistrations(v.Readback.Coverage, v.FollowUp.Coverage) ||
			v.FollowUp.MaxAgeMS != v.Readback.MaxAgeMS || !v.Readback.At.Before(v.FollowUp.At) || v.FollowUp.KnownAt.Before(v.Readback.KnownAt))) {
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
	matched := func(f supply.Finding) bool {
		dep := f.Dependency
		return dep != nil && dep.SupplyBinding == c.SupplyBinding && dep.SupplyComponent == c.SupplyComponent
	}
	if !matched(r.Findings[0]) {
		row.owner = ""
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
	var business []sourceview.Citation
	if v.Business.Evidence != nil {
		ref := reference(*v.Business.Evidence)
		check.Evidence = &ref
		business = append(business, *v.Business.Evidence)
	}
	row.event.Review = &Review{v.CaseID, c.ChangeRef, c.AppliedAt, v.Baseline.Findings[0].Decision,
		v.Readback.Findings[0].Decision, follow, v.CloseRecommended, []Check{check}}
	baselineEntry := supplyEntry(a, v.Baseline, v.Baseline.Findings[0])
	readbackEntry := supplyEntry(a, v.Readback, v.Readback.Findings[0])
	row.attachReview(baselineEntry, readbackEntry)
	row.attachReviewCheckpoints(baselineEntry, readbackEntry, reviewCheckpointBindings{
		baseline: matched(v.Baseline.Findings[0]), readback: matched(v.Readback.Findings[0]), latest: matched(r.Findings[0]),
	}, v.Business.Coverage, business)
	return []entry{row}, nil
}

// A follow-up is issued by the kernel only after the readback and business
// checks passed. Include that checkpoint even when the separate repair file
// is absent. The user's report history still has one row per original report.
func (row *entry) attachReview(before, readback entry) {
	e := &row.event
	r := e.Review
	e.signal.Verification, e.signal.ChangeRef, e.signal.AppliedAt = e.Decision, r.ChangeRef, r.AppliedAt
	if before.key == row.key {
		e.legacyOwner = before.owner
		e.prior = append(e.prior, before.event.signal)
	}
	if r.FollowUp != "" && readback.key == row.key {
		verified := readback.event.signal
		verified.Verification, verified.ChangeRef, verified.AppliedAt = "ready_to_close", r.ChangeRef, r.AppliedAt
		e.prior = append(e.prior, verified)
	}
}
