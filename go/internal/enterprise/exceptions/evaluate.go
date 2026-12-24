package exceptions

import (
	"slices"
	"time"
)

// Evaluate is side-effect free. The caller supplies the current trusted
// case projection and clock on every read, including after process restart.
// The exception and incident views never replace the risk projection.
func Evaluate(l Ledger, s Subject, now time.Time) (Report, error) {
	if !s.valid() || now.IsZero() {
		return Report{}, ErrInvalid
	}
	now = now.UTC()
	r := Report{Schema: Schema, Mode: "synthetic", Subject: s, Eligible: s.eligible(),
		Revision:  Revision{At: now, State: "none", Reason: "no_exception"},
		Incidents: []Incident{}, History: []Revision{}}
	seen := map[string]bool{}
	for _, entry := range l.records {
		in := entry.Input
		if in.Subject.Scope != s.Scope || in.Subject.CaseID != s.CaseID {
			return Report{}, ErrConflict
		}
		r.History = append(r.History, in.revision(in.Subject, entry.At))
		if i := in.Incident; i != nil && !seen[i.IncidentRef] {
			r.Incidents = append(r.Incidents, *i)
			seen[i.IncidentRef] = true
		}
	}
	slices.Reverse(r.History)
	if len(l.records) > 0 {
		last := l.records[len(l.records)-1]
		in := last.Input
		r.Revision = in.revision(s, now)
		if now.Before(last.At) {
			r.State, r.Reason = "needs_review", "clock_before_record"
		}
		r.RequesterRef, r.BasisRef = in.Request.RequesterRef, in.Request.BasisRef
		r.ControlRef, r.ExpiresAt = in.Request.ControlRef, in.Request.ExpiresAt
		r.ReviewAt = r.ExpiresAt
		if a := in.Approval; a != nil {
			r.ApproverRef = a.ApproverRef
		}
		if a := in.Authority; a != nil {
			r.GrantExpiresAt = a.ValidUntil
			if a.ValidUntil.Before(r.ReviewAt) {
				r.ReviewAt = a.ValidUntil
			}
		}
		if c := in.Control; c != nil {
			r.ControlState, r.ControlEvidenceRef, r.ControlExpiresAt = c.State, c.EvidenceRef, c.ExpiresAt
			if c.ExpiresAt.Before(r.ReviewAt) {
				r.ReviewAt = c.ExpiresAt
			}
		}
		r.Active = r.State == "active"
		r.ReviewDue = !r.Active
	}
	r.guidance()
	return r, nil
}

func (in Input) revision(current Subject, now time.Time) Revision {
	state, reason := in.status(current, now)
	v := Revision{Version: in.Version + 1, Kind: in.Request.Kind, At: now, State: state, Reason: reason, RequestRef: in.Request.RequestRef}
	if in.Approval != nil {
		v.ApprovalRef = in.Approval.ApprovalRef
	}
	return v
}

func (in Input) status(current Subject, now time.Time) (string, string) {
	q, a, b, c := in.Request, in.Authority, in.Approval, in.Control
	switch {
	case current.AssignmentVersion == in.Subject.AssignmentVersion && current.AssigneeRevision != in.Subject.AssigneeRevision:
		return "needs_review", "identity_changed"
	case current != in.Subject:
		return "needs_review", "case_changed"
	case !current.Confirmed:
		return "needs_review", "risk_not_confirmed"
	case !current.eligible():
		return "needs_review", "assignee_unconfirmed"
	case q.RequesterRef != current.AssigneeRef:
		return "blocked", "wrong_requester"
	case !now.Before(q.ExpiresAt):
		return "expired", "exception_expired"
	case a == nil:
		return "needs_review", "authority_missing"
	case a.State == "departed":
		return "needs_review", "identity_departed"
	case a.State == "revoked":
		return "needs_review", "authority_revoked"
	case a.State == "changed" || a.RequesterRef != q.RequesterRef:
		return "needs_review", "identity_changed"
	case !now.Before(a.ValidUntil):
		return "expired", "authority_expired"
	case !a.ObservedAt.Equal(in.At):
		return "needs_review", "authority_stale"
	case b == nil:
		return "needs_review", "approval_missing"
	case overlaps(b.ApproverRef, q.RequesterRef, current.OwnerRef, current.AssigneeRef) ||
		overlaps(a.ApproverRef, q.RequesterRef, current.OwnerRef, current.AssigneeRef):
		return "blocked", "self_approval"
	case b.ApproverRef != approver || a.ApproverRef != b.ApproverRef || a.Permission != "approve_"+q.Kind ||
		a.GrantRef != b.GrantRef || a.Revision != b.PolicyRevision || b.ApprovedAt.Before(a.ValidFrom):
		return "blocked", "approval_unauthorized"
	case b.Decision != "approved" || !q.RequestedAt.Before(b.ApprovedAt) || !b.ApprovedAt.Before(q.ExpiresAt):
		return "blocked", "approval_invalid"
	}
	digest, err := RequestDigest(current, q)
	switch {
	case err != nil || digest != b.RequestDigest || b.ApprovalRef == q.RequestRef:
		return "blocked", "approval_mismatch"
	case c == nil:
		return "needs_review", "control_missing"
	case c.ControlRef != q.ControlRef || c.EvidenceRef == q.BasisRef || c.ObserverRef != observer ||
		overlaps(c.ObserverRef, q.RequesterRef, current.OwnerRef, current.AssigneeRef, b.ApproverRef):
		return "blocked", "control_not_independent"
	case !now.Before(c.ExpiresAt):
		return "expired", "control_expired"
	case c.State == "failed":
		return "needs_review", "control_failed"
	case c.ObservedAt.Before(q.RequestedAt) || c.State == "unknown":
		return "needs_review", "control_unproven"
	case q.Kind == "false_positive" && c.State != "disproved":
		return "needs_review", "counterexample_missing"
	case q.Kind != "false_positive" && c.State != "effective":
		return "needs_review", "control_unproven"
	default:
		return "active", "evidence_matched"
	}
}

func (r *Report) guidance() {
	switch {
	case r.Active:
		r.ActionEN = "Recheck the exception by the earliest deadline. Keep the original finding and track each incident separately."
		r.ActionZH = "请在最早截止时间前复核例外。保留原风险，逐项跟踪独立事件。"
	case r.State == "expired":
		r.ActionEN = "The exception or its supporting evidence expired. Return the risk to review and obtain current evidence."
		r.ActionZH = "例外或支撑证据已到期。请重新核实风险，补充当前有效的证据。"
	case r.Reason == "case_changed":
		r.ActionEN = "The case, assignment or evidence changed. Reassess the current round before relying on an exception."
		r.ActionZH = "案件、受理人或证据已变更。请按当前轮次重新核实例外范围。"
	case !r.Eligible:
		r.ActionEN = "Confirm the finding and the responsible assignee before considering an exception."
		r.ActionZH = "先确认原风险并核实当前受理人，再评估例外。"
	case r.State == "none":
		r.ActionEN = "No exception is on record. Only synthetic exports are supported."
		r.ActionZH = "暂无例外记录。此处仅核对合成导出。"
	case r.Reason == "control_failed" || r.Reason == "control_missing" || r.Reason == "control_unproven" ||
		r.Reason == "control_not_independent" || r.Reason == "counterexample_missing":
		r.ActionEN = "Recheck the compensating control or counterexample with an independent source. Continue incident follow-up."
		r.ActionZH = "请通过独立来源复核补偿控制或误报反证，继续跟进历史事件。"
	case r.Reason == "clock_before_record":
		r.ActionEN = "The local clock precedes the latest import. Verify its time before reassessing."
		r.ActionZH = "本机时间早于最新导入时间。请核对时钟并重新评估。"
	default:
		r.ActionEN = "Recheck identity, authority and the independent decision for this exact request. Keep the risk under review."
		r.ActionZH = "重新核对人员身份、当前授权及这份申请的独立批准记录。原风险仍需复核。"
	}
}
