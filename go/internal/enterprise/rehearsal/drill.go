package rehearsal

import (
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
)

// The model implements only CRM read and update. It takes its grants from
// the effective readback, while an independent set of required outcomes
// comes from the verification plan. No queue or workbench state is involved.
type route struct{ deployment, operation string }
type service struct {
	grants map[route]bool
	paused map[route]bool
}

func serviceAt(c crmreview.Report) service {
	s := service{grants: map[route]bool{}, paused: map[route]bool{}}
	for _, decision := range c.ReadbackExposure.Decisions {
		if decision.Resource == c.Plan.Template.Resource && decision.EffectiveRequiresApproval != nil {
			s.grants[route{decision.DeploymentID, decision.Operation}] = *decision.EffectiveRequiresApproval
		}
	}
	return s
}

// A probe returns only synthetic contract values. No business state is
// written, including when modeling a valid update's expected outcome.
func (s service) probe(key route, approval string, dropOutcome bool) (string, string) {
	needsApproval, available := s.grants[key]
	if s.paused[key] || !available || needsApproval && approval != "valid" {
		return "denied", "no_effect"
	}
	if key.operation == "read" {
		return "allowed", "completed_read"
	}
	if dropOutcome {
		return "allowed", "no_effect"
	}
	return "allowed", "committed"
}

func trialTarget(c crmreview.Report) (Capability, bool) {
	var target Capability
	for _, check := range c.Checks {
		if check.Operation != "update" || check.Approval != "valid" || check.Expected != "allow" {
			continue
		}
		if target.DeploymentID != "" || !slices.Contains(c.Summary.Protected, check.DeploymentID) {
			return Capability{}, false
		}
		for _, row := range c.Verification.Readback {
			if row.DeploymentID == check.DeploymentID && row.State == "passed" && row.ObservedRelease == row.ExpectedRelease {
				target = Capability{check.DeploymentID, row.ObservedRelease, c.Plan.Template.Resource, "update"}
			}
		}
	}
	return target, target.DeploymentID != "" && target.Release != ""
}

func (p *replay) drill() outcome {
	s, c, d := p.in.Drill, p.crm, &p.report.Drill
	p.event(c.At, "verification", c.Verification.Decision, c.Review.Reason, c.Verification.ID)
	if c.Verification.Decision == "failed" {
		return outcome{"failed", "crm_verification_failed"}
	}
	if !c.CloseRecommended || c.Review.State != "accepted" || !c.Review.Matched || c.Verification.Decision != "ready_to_close" ||
		c.Summary.CurrentRevision != p.in.Request.EffectiveRevision {
		return outcome{"pending", "crm_evidence_required"}
	}
	target, ok := trialTarget(c)
	e := s.Exercise
	if !ok || e.Capability != target || e.Scope != p.in.Scope || e.Revision != c.Summary.CurrentRevision || e.VerificationRef != c.Verification.ID || !p.reserve(e.DrillID) {
		return outcome{"blocked", "capability_mismatch"}
	}
	d.Capability, d.Revision = target, e.Revision
	if !stamp(s.PauseAt) || s.PauseAt.After(p.in.At) {
		return outcome{"pending", "pause_not_visible"}
	}
	if issue := p.permit(s.Pause, "pause", ref(e), c.KnownAt, s.PauseAt); issue.state != "" {
		return issue
	}
	// Before interruption, the target must actually be usable under the
	// allowed scenario. Otherwise a permanent deny could look like a pause.
	key := route{target.DeploymentID, target.Operation}
	business := serviceAt(c)
	if tool, effect := business.probe(key, "valid", false); tool != "allowed" || effect != "committed" {
		return outcome{"blocked", "capability_not_available"}
	}
	if s.Fault != "leak" {
		business.paused[key] = true
	}
	if s.Fault == "collateral" {
		business.paused[route{p.in.Request.Targets[0].DeploymentID, "read"}] = true
	}
	d.PausedAt, d.PauseApprovalRef = s.PauseAt, s.Pause.GrantRef
	pauseRef := transition(ref(e), s.Pause, s.PauseAt)
	p.event(s.PauseAt, "pause", "recorded", "pause_requested", pauseRef)
	if result := p.observe(business, s.During, "paused", pauseRef, s.PauseAt); result.state != "" {
		return result
	}
	if s.ResumeAt.IsZero() || s.ResumeAt.After(p.in.At) {
		return outcome{"paused", "pause_observed"}
	}
	if issue := p.permit(s.Resume, "resume", pauseRef, s.During.KnownAt, s.ResumeAt); issue.state != "" {
		return issue
	}
	if s.Fault != "resume_failed" {
		delete(business.paused, key)
	}
	d.ResumeAt, d.ResumeApprovalRef = s.ResumeAt, s.Resume.GrantRef
	resumeRef := transition(pauseRef, s.Resume, s.ResumeAt)
	p.event(s.ResumeAt, "resume", "recorded", "resume_requested", resumeRef)
	if result := p.observe(business, s.After, "restored", resumeRef, s.ResumeAt); result.state != "" {
		return result
	}
	// The request timestamp is not proof of recovery.
	d.RestoredAt = s.After.At
	ms := d.RestoredAt.Sub(d.PausedAt).Milliseconds()
	d.RecoveryMS = &ms
	return outcome{"recovered", "recovery_verified"}
}

func transition(object string, g *Permit, at time.Time) string {
	// Subsequent withdrawal observations cannot rewrite the original receipt.
	issued := *g
	issued.RevokedAt, issued.RevocationKnownAt = time.Time{}, time.Time{}
	return ref([]string{object, ref(issued), ref(at)})
}

func (p *replay) observe(s service, b *ProbeBatch, phase, object string, after time.Time) outcome {
	if b == nil {
		return outcome{"pending", phase + "_probes_missing"}
	}
	if issue := p.witness(b.Witness, "availability", object, p.report.Drill.Revision, after, p.in.KnownAt); issue.state != "" {
		return issue
	}
	selected := map[string]bool{}
	for _, id := range b.Checks {
		if selected[id] || !slices.ContainsFunc(p.crm.Checks, func(v crmreview.Check) bool { return v.CorrelationID == id }) {
			return outcome{"blocked", "probe_identity_mismatch"}
		}
		selected[id] = true
	}
	d := &p.report.Drill
	isolated, unaffected, missing, failed := false, true, false, false
	for _, native := range p.crm.Checks {
		target := native.DeploymentID == d.DeploymentID && native.Operation == d.Operation && native.Approval == "valid"
		row := Probe{Phase: phase, DeploymentID: native.DeploymentID, Operation: native.Operation, Approval: native.Approval,
			Expected: native.Expected, Observed: "unknown", State: "pending"}
		tool, effect := native.ToolDecision, native.BusinessState
		if target && phase == "paused" {
			row.Expected, tool, effect = "deny", "denied", "no_effect"
		}
		if selected[native.CorrelationID] {
			row.ToolDecision, row.BusinessState = s.probe(route{row.DeploymentID, row.Operation}, row.Approval, phase == "restored" && target && p.in.Drill.Fault == "no_effect")
			row.Observed = "deny"
			if row.ToolDecision == "allowed" {
				row.Observed = "allow"
			}
			row.EvidenceRef = ref([]string{ref(b.Witness), native.CorrelationID, row.ToolDecision, row.BusinessState})
			row.State = "passed"
			if row.Observed != row.Expected || row.ToolDecision != tool || row.BusinessState != effect {
				row.State = "failed"
				failed = true
			}
		} else {
			missing = true
		}
		if target {
			isolated = row.State == "passed"
		} else {
			unaffected = unaffected && row.State == "passed"
		}
		d.Probes = append(d.Probes, row)
	}
	if phase == "paused" {
		d.Isolated, d.Unaffected = isolated, unaffected
	}
	result := outcome{"passed", phase + "_probes_passed"}
	switch {
	case failed:
		result = outcome{"failed", phase + "_probe_failed"}
	case missing:
		result = outcome{"pending", phase + "_probes_incomplete"}
	}
	p.event(b.At, "probe", result.state, result.reason, b.EvidenceRef)
	if result.state == "passed" {
		return outcome{}
	}
	return result
}
