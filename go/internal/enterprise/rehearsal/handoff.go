package rehearsal

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
)

// Keep the identity of a command distinct from its contents. Changing its
// targets, approval, revision or plan must cause a conflict under the same key.
func operationKey(q Request) string {
	return ref([]string{"crm-change", q.Scope.TenantID, q.Scope.Region, q.Scope.Environment, q.Scope.Connector, q.ChangeID})
}

func order(a, b crmreview.ApprovedBinding) int {
	return strings.Compare(a.DeploymentID, b.DeploymentID)
}

func approvedRequest(r crmreview.Report) Request {
	a := *r.Approval.Receipt
	a.Bindings = slices.Clone(a.Bindings)
	slices.SortFunc(a.Bindings, order)
	// The immutable decision was available before the simulated change.
	// Later status evidence is evaluated by crmreview, not backdated.
	a.ObservedAt, a.KnownAt, a.WithdrawnAt = time.Time{}, time.Time{}, time.Time{}
	return Request{Scope: r.Plan.Scope, CaseID: r.Baseline.ID, PlanRef: r.Plan.ID, ApprovalRef: a.ApprovalRef, ApprovalDigest: ref(a),
		ExecutorRef: a.ExecutorRef, ChangeID: a.ChangeID, Resource: r.Plan.Template.Resource,
		PreviousRevision: r.Plan.Effective.SourceRevision, EffectiveRevision: a.EffectiveRevision, Targets: a.Bindings}
}

func (p *replay) authorize() outcome {
	in, c, h := &p.in, &p.crm, &p.report.Handoff
	if c.Approval.State != "accepted" || c.Approval.Receipt == nil || c.Approval.Authority == nil {
		return outcome{c.Approval.State, c.Approval.Reason}
	}
	if !separateSources(in.CRM) {
		return outcome{"blocked", "rehearsal_authority_conflict"}
	}
	a := c.Approval.Receipt
	if c.Followup != nil || c.Current.RoundNumber() != c.Baseline.RoundNumber() {
		return outcome{"blocked", "crm_review_superseded"}
	}
	if !in.KnownAt.Before(c.Plan.Template.ReviewExpiresAt) || !in.KnownAt.Before(a.ExpiresAt) || !in.KnownAt.Before(c.Approval.Authority.ValidUntil) {
		return outcome{"blocked", "approval_expired"}
	}
	approved := approvedRequest(*c)
	p.report.ApprovalRef = approved.ApprovalRef
	h.Targets = slices.Clone(approved.Targets)
	h.RequestRef, h.IdempotencyKey = ref(approved), operationKey(approved)
	slices.SortFunc(in.Request.Targets, order)
	if !slices.Equal(approved.Targets, in.Request.Targets) {
		return outcome{"blocked", "targets_mismatch"}
	}
	if approved.ExecutorRef != forAction("apply").holder || h.RequestRef == "" || ref(in.Request) != h.RequestRef {
		return outcome{"blocked", "request_mismatch"}
	}
	p.reserved[strings.ToLower(a.GrantRef)] = true
	p.reserved[strings.ToLower(a.ApprovalRef)] = true
	if result := p.permit(in.Execution, "apply", h.RequestRef, a.AvailableAt, c.Verification.Change.ExecutedAt); result.state != "" {
		return result
	}
	h.ExecutionRef = in.Execution.GrantRef
	p.event(a.ApprovedAt, "approval", "accepted", "approval_verified", a.ApprovalRef)
	p.event(in.Execution.KnownAt, "lease", "accepted", "apply_authorized", h.ExecutionRef)
	return outcome{}
}

// Missing rows are a gap in coverage. Unexpected, conflicting or repeated
// rows take precedence over such gaps, including on protected deployments.
func (s BindingSnapshot) coverage(expected map[string]Binding) (complete, consistent bool) {
	seen := map[string]bool{}
	for _, b := range s.Bindings {
		want, ok := expected[b.DeploymentID]
		if !ok || seen[b.DeploymentID] || b != want {
			return false, false
		}
		seen[b.DeploymentID] = true
	}
	return len(seen) == len(expected), true
}

func (p *replay) prepare() (receiver, outcome) {
	in, q := p.in, p.in.Request
	s := in.Preflight
	if s == nil {
		return receiver{}, outcome{"pending", "preflight_missing"}
	}
	at := p.crm.Verification.Change.ExecutedAt
	if issue := p.witness(s.Witness, "preflight", ref(q), q.PreviousRevision, in.Execution.KnownAt, at); issue.state != "" {
		return receiver{}, issue
	}
	if !s.KnownAt.Before(at) || at.Sub(s.At) > freshness {
		return receiver{}, outcome{"blocked", "preflight_observation_stale"}
	}
	t := p.crm.Plan.Template
	observed := map[string]Binding{}
	for _, target := range t.Targets {
		observed[target.DeploymentID] = Binding{target.DeploymentID, target.Release, t.SharedBinding}
	}
	if complete, consistent := s.coverage(observed); !consistent {
		return receiver{}, outcome{"blocked", "preflight_target_drift"}
	} else if !complete {
		return receiver{}, outcome{"pending", "preflight_incomplete"}
	}
	p.event(s.At, "preflight", "verified", "targets_and_revision_match", s.EvidenceRef)
	return receiver{revision: s.Revision, bindings: observed, original: maps.Clone(observed)}, outcome{}
}

func (p *replay) handoff() outcome {
	if result := p.authorize(); result.state != "" {
		return result
	}
	r, result := p.prepare()
	if result.state != "" {
		return result
	}
	in, h := p.in, &p.report.Handoff
	last := in.Preflight.KnownAt
	interrupted := false
	var confirmed receipt
	for i, d := range in.Deliveries {
		if !stamp(d.At) || !d.At.After(last) || !d.At.Before(p.crm.Verification.At) {
			return outcome{"blocked", "delivery_time_invalid"}
		}
		last = d.At
		if d.Key != h.IdempotencyKey || d.RequestRef != h.RequestRef {
			return outcome{"blocked", "idempotency_conflict"}
		}
		var ok bool
		switch d.Kind {
		case "submit":
			if i != 0 || !d.At.Equal(p.crm.Verification.Change.ExecutedAt) {
				return outcome{"blocked", "unexpected_submission"}
			}
			h.Submissions++
			sent, accepted := r.accept(in.Request, h.ExecutionRef, d)
			if !accepted {
				return outcome{"blocked", "receiver_precondition_failed"}
			}
			if len(sent.Applied) > 0 {
				h.Applications++
			}
			p.event(d.At, "submission", "sent", "contract_received", h.RequestRef)
			switch d.Fault {
			case "lost", "unknown":
				p.event(d.At, "receipt", "missing", "receipt_lost", h.RequestRef)
				if d.StatusAt.IsZero() {
					interrupted = true
					continue
				}
				if !stamp(d.StatusAt) || !d.StatusAt.After(d.At) || !d.StatusAt.Before(p.crm.Verification.At) {
					return outcome{"pending", "status_required"}
				}
				last = d.StatusAt
				confirmed, ok = p.status(&r, d, d.StatusAt)
			case "interrupted":
				p.event(d.At, "session", "stopped", "sender_exited", h.RequestRef)
				interrupted = true
				continue
			default:
				confirmed, ok = sent, true
			}
		case "restart", "duplicate":
			// A new client has only the original operation key and payload.
			// Without receiver history, even the first visible redelivery must stop.
			h.Duplicates++
			if d.Kind == "restart" || interrupted || r.saved == nil {
				interrupted = false
				confirmed, ok = p.status(&r, d, d.At)
			} else {
				confirmed, ok = r.accept(in.Request, h.ExecutionRef, d)
				if ok {
					p.event(d.At, "duplicate", "deduplicated", "same_receipt", h.RequestRef)
				}
			}
		}
		if !ok {
			return outcome{"pending", "status_unknown"}
		}
		h.ReceiptRef = ref(confirmed)
		h.AppliedTargets = append(h.AppliedTargets[:0], confirmed.Applied...)
		p.event(last, "receipt", confirmed.State, "receiver_record", h.ReceiptRef)
		switch confirmed.State {
		case "rejected":
			return outcome{"failed", "receiver_rejected"}
		case "partial":
			return p.compensate(&r, confirmed)
		}
	}
	if interrupted || h.ReceiptRef == "" {
		return outcome{"pending", "status_required"}
	}
	if confirmed.State != "applied" || r.revision != in.Request.EffectiveRevision || !slices.Equal(confirmed.Applied, in.Request.Targets) {
		return outcome{"failed", "receipt_inconsistent"}
	}
	return outcome{"applied", "handoff_confirmed"}
}

func (p *replay) status(r *receiver, d Delivery, at time.Time) (receipt, bool) {
	p.report.Handoff.StatusQueries++
	row, ok := r.lookup(d.Key, d.RequestRef)
	if !ok || d.Fault == "unknown" {
		p.event(at, "status", "pending", "status_unknown", d.Key)
		return receipt{}, false
	}
	p.event(at, "status", "confirmed", "prior_operation_found", ref(row))
	return row, true
}

func (p *replay) compensate(r *receiver, original receipt) outcome {
	c, h := p.in.Compensation, &p.report.Handoff
	if c == nil {
		return outcome{"failed", "partial_change_stopped"}
	}
	if !stamp(c.At) || c.At.After(p.in.At) || !c.At.Before(p.crm.Verification.At) {
		return outcome{"blocked", "compensation_time_invalid"}
	}
	if issue := p.permit(c.Grant, "compensate", h.ReceiptRef, original.At, c.At); issue.state != "" {
		return issue
	}
	p.event(c.Grant.KnownAt, "lease", "accepted", "compensation_authorized", c.Grant.GrantRef)
	if !r.compensate(original) {
		return outcome{"blocked", "compensation_revision_drift"}
	}
	h.Compensations++
	h.CompensationRevision = r.revision
	h.CompensationRef = ref([]string{h.ReceiptRef, c.Grant.GrantRef, r.revision, ref(r.bindings), ref(c.At)})
	p.event(c.At, "compensation", "applied", "partial_change_reversed", h.CompensationRef)
	if c.Readback == nil {
		return outcome{"pending", "compensation_readback_missing"}
	}
	if issue := p.witness(c.Readback.Witness, "rollback", h.CompensationRef, r.revision, c.At, p.in.KnownAt); issue.state != "" {
		return issue
	}
	if complete, consistent := c.Readback.coverage(r.original); !consistent || !maps.Equal(r.bindings, r.original) {
		return outcome{"failed", "compensation_readback_failed"}
	} else if !complete {
		return outcome{"pending", "compensation_readback_missing"}
	}
	h.CompensationVerified = true
	p.event(c.Readback.At, "readback", "verified", "previous_bindings_restored", c.Readback.EvidenceRef)
	return outcome{"compensated", "previous_bindings_restored"}
}
