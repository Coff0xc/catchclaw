package crmreview

import (
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

// ApprovalAuthority is a synthetic view of a grant from the policy registry.
// It grants only the approval role, never permission to apply a change.
type ApprovalAuthority struct {
	Schema       string               `json:"schema"`
	SourceID     string               `json:"source_id"`
	AuthorityRef string               `json:"authority_ref"`
	Scope        risk.Scope           `json:"scope"`
	GrantRef     string               `json:"grant_ref"`
	Revision     string               `json:"revision"`
	Permission   string               `json:"permission"`
	Resource     string               `json:"resource"`
	ReviewRole   string               `json:"review_role"`
	ApproverRef  string               `json:"approver_ref"`
	Targets      []remediation.Target `json:"targets"`
	ValidFrom    time.Time            `json:"valid_from"`
	ValidUntil   time.Time            `json:"valid_until"`
	RevokedAt    time.Time            `json:"revoked_at,omitzero"`
	ObservedAt   time.Time            `json:"observed_at"`
	KnownAt      time.Time            `json:"known_at"`
}

type ApprovedBinding struct {
	DeploymentID string `json:"deployment_id"`
	Release      string `json:"release"`
	From         string `json:"from"`
	To           string `json:"to"`
}

// ChangeApproval is an independent decision on a proposed change. Its
// original availability precedes execution. The later status observation
// establishes whether it has been withdrawn as of this synthetic cutoff.
type ChangeApproval struct {
	Schema            string            `json:"schema"`
	SourceID          string            `json:"source_id"`
	AuthorityRef      string            `json:"authority_ref"`
	Scope             risk.Scope        `json:"scope"`
	ApprovalRef       string            `json:"approval_ref"`
	GrantRef          string            `json:"grant_ref"`
	PolicyRevision    string            `json:"policy_revision"`
	ApproverRef       string            `json:"approver_ref"`
	Decision          string            `json:"decision"`
	CaseRef           string            `json:"case_ref"`
	PlanRef           string            `json:"plan_ref"`
	Strategy          string            `json:"strategy"`
	ChangeID          string            `json:"change_id"`
	ExecutorRef       string            `json:"executor_ref"`
	PreviousRevision  string            `json:"previous_revision"`
	EffectiveRevision string            `json:"effective_revision"`
	Bindings          []ApprovedBinding `json:"bindings"`
	ApprovedAt        time.Time         `json:"approved_at"`
	AvailableAt       time.Time         `json:"available_at"`
	ExpiresAt         time.Time         `json:"expires_at"`
	WithdrawnAt       time.Time         `json:"withdrawn_at,omitzero"`
	ObservedAt        time.Time         `json:"observed_at"`
	KnownAt           time.Time         `json:"known_at"`
}

type ApprovalCheck struct {
	State     string             `json:"state"`
	Reason    string             `json:"reason_code"`
	Authority *ApprovalAuthority `json:"authority,omitempty"`
	Receipt   *ChangeApproval    `json:"receipt,omitempty"`
}

func (r *Report) checkApproval(in Input, policy ingest.Policy) {
	r.Approval = in.approvalCheck(r.Plan, policy)
	// The CLI's verification and case history stand on their own. This new
	// gate may withhold a recommendation, never promote a result, erase a
	// failure or hide a recurrence.
	if r.CloseRecommended && r.Approval.State != "accepted" {
		r.CloseRecommended = false
		r.Decision = "needs_evidence"
	}
}

func (in Input) approvalCheck(plan remediation.Plan, p ingest.Policy) ApprovalCheck {
	a, c := in.ApprovalAuthority, in.ChangeApproval
	if c == nil {
		return ApprovalCheck{State: "pending", Reason: "approval_missing"}
	}
	if a == nil {
		return ApprovalCheck{State: "pending", Reason: "approval_authority_missing"}
	}
	if a.Scope != in.Scope || c.Scope != in.Scope {
		return ApprovalCheck{State: "blocked", Reason: "approval_scope_mismatch"}
	}
	// Keep out-of-scope and not-yet-visible identities out of the report.
	if !in.visibleStatus(a.ObservedAt, a.KnownAt) || !in.visibleStatus(c.ObservedAt, c.KnownAt) ||
		a.RevokedAt.After(a.ObservedAt) || c.WithdrawnAt.After(c.ObservedAt) ||
		c.ApprovedAt.After(c.ObservedAt) || c.AvailableAt.After(c.KnownAt) {
		return ApprovalCheck{State: "pending", Reason: "approval_not_visible"}
	}
	check := ApprovalCheck{Authority: a, Receipt: c, State: "blocked"}
	switch {
	case !a.RevokedAt.IsZero():
		check.Reason = "approval_authority_revoked"
	case !c.WithdrawnAt.IsZero():
		check.Reason = "approval_withdrawn"
	case a.ObservedAt.Before(in.At) || c.ObservedAt.Before(in.At):
		check.State, check.Reason = "pending", "approval_stale"
	case !in.distinctApprover(p):
		check.Reason = "approval_not_independent"
	case !in.trustedApprovalSources(p):
		check.Reason = "approval_source_mismatch"
	case a.GrantRef == "" || a.GrantRef != c.GrantRef || a.Revision == "" || a.Revision != c.PolicyRevision ||
		a.ApproverRef != "reviewer:crm-change-board" || a.ApproverRef != c.ApproverRef ||
		a.Permission != "approve_binding_change" || a.ReviewRole != "team:crm-change-review" ||
		a.ReviewRole != plan.Template.ReviewRole || a.Resource != plan.Template.Resource:
		check.Reason = "approval_not_authorized"
	case c.Decision != "approved" || c.ApprovalRef == "" || strings.EqualFold(c.ApprovalRef, c.ChangeID):
		check.Reason = "approval_not_granted"
	case c.CaseRef != plan.CaseID || c.PlanRef != plan.ID || c.Strategy != "split_by_task":
		check.Reason = "approval_plan_mismatch"
	case c.ChangeID != in.Change.ChangeID || c.ExecutorRef != in.Change.ExecutorRef:
		check.Reason = "approval_change_mismatch"
	case c.PreviousRevision != plan.Effective.SourceRevision || c.EffectiveRevision != in.Change.EffectiveRevision:
		check.Reason = "approval_revision_mismatch"
	case !approvedBindings(plan, a.Targets, c.Bindings):
		check.Reason = "approval_binding_mismatch"
	case !c.ApprovedAt.After(plan.At) || c.AvailableAt.Before(c.ApprovedAt) || !c.AvailableAt.Before(in.Change.ExecutedAt):
		check.Reason = "approval_not_before_execution"
	case a.ValidFrom.IsZero() || a.ValidFrom.After(c.ApprovedAt) || !in.KnownAt.Before(a.ValidUntil) ||
		!in.KnownAt.Before(c.ExpiresAt) || c.ExpiresAt.After(a.ValidUntil) || c.ExpiresAt.After(plan.Template.ReviewExpiresAt):
		check.Reason = "approval_window_invalid"
	default:
		check.State, check.Reason = "accepted", "approval_verified"
	}
	return check
}

func (in Input) visibleStatus(obs, known time.Time) bool {
	return !obs.IsZero() && !obs.After(in.At) && !known.Before(obs) && !known.After(in.KnownAt)
}

func (in Input) distinctApprover(p ingest.Policy) bool {
	reviewer := p.ReviewerFor(in.query(in.VerifyAt).Scope)
	a, c := in.ApprovalAuthority, in.ChangeApproval
	for _, person := range []string{a.ApproverRef, c.ApproverRef, a.AuthorityRef, c.AuthorityRef} {
		if person == "" || strings.EqualFold(person, in.Change.ExecutorRef) || strings.EqualFold(person, reviewer) ||
			(in.Review != nil && strings.EqualFold(person, in.Review.ReviewerRef)) {
			return false
		}
	}
	return true
}

// The two reserved sources are a local synthetic contract, not evidence
// of a real identity. Business probe approvals cannot fill either role.
func (in Input) trustedApprovalSources(p ingest.Policy) bool {
	a, c := in.ApprovalAuthority, in.ChangeApproval
	if a.Schema != "catchclaw.crm-approval-authority/v1" || c.Schema != "catchclaw.crm-change-approval/v1" ||
		a.SourceID != "change-policy" || a.AuthorityRef != "team:crm-governance" ||
		c.SourceID != "change-decisions" || c.AuthorityRef != "team:crm-approvals" {
		return false
	}
	for _, src := range p.Sources {
		for _, reserved := range []string{a.SourceID, c.SourceID, a.AuthorityRef, c.AuthorityRef, a.ApproverRef} {
			if strings.EqualFold(src.AuthorityRef, reserved) || strings.EqualFold(src.ID, reserved) {
				return false
			}
		}
	}
	return true
}

// Compare complete sets, including application release and binding direction.
// Deployment labels or a count alone cannot establish a scope match.
func approvedBindings(plan remediation.Plan, granted []remediation.Target, approved []ApprovedBinding) bool {
	i := slices.IndexFunc(plan.Alternatives, func(alt remediation.Alternative) bool {
		return alt.Strategy == "split_by_task" && alt.Status == "ready_for_review"
	})
	if i < 0 {
		return false
	}
	changes := plan.Alternatives[i].BindingChanges
	if len(changes) == 0 || len(granted) != len(changes) || len(approved) != len(changes) {
		return false
	}
	releases := map[string]string{}
	for _, d := range plan.Template.Targets {
		releases[d.DeploymentID] = d.Release
	}
	grants := map[string]string{}
	for _, d := range granted {
		grants[d.DeploymentID] = d.Release
	}
	bindings := map[string]ApprovedBinding{}
	for _, b := range approved {
		bindings[b.DeploymentID] = b
	}
	for _, expected := range changes {
		id := expected.DeploymentID
		b, ok := bindings[id]
		if !ok || releases[id] == "" || grants[id] != releases[id] || b.Release != releases[id] || b.From != expected.From || b.To != expected.To {
			return false
		}
	}
	return true
}
