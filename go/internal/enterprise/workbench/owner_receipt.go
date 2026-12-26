package workbench

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const ownerReceiptTarget = "evidence-receipt/v2"

// One immutable proof per protected assignment. No access token, credential
// digest, source bytes or browser assertion belongs in the journal.
type ownerProof struct {
	Epoch       string    `json:"epoch"`
	SubjectRef  string    `json:"subject_ref"`
	Role        string    `json:"role"`
	Assignee    string    `json:"assignee"`
	Mandate     string    `json:"mandate"`
	From        time.Time `json:"not_before"`
	Until       time.Time `json:"expires_at"`
	Task        string    `json:"task_id"`
	KernelCase  string    `json:"kernel_case_id"`
	Revision    string    `json:"effective_revision"`
	Grant       uint64    `json:"source_grant"`
	Round       uint64    `json:"check_round"`
	OnCall      bool      `json:"on_call"`
	OwnerDue    time.Time `json:"owner_due_at"`
	Case        string    `json:"case_id"`
	RiskRound   uint64    `json:"risk_round"`
	Publication uint64    `json:"publication"`
	Change      uint64    `json:"change"`
	Material    string    `json:"material_digest"`
	Summary     string    `json:"summary_digest"`
}

type ownerAccount struct {
	Name, Role string
	Expires    time.Time
}

type ownerAuthority struct {
	realm, epoch string
	accounts     map[string]ownerAccount
	task         dispatch.Task
	round        uint64
}

func (a accessControl) ownerAuthority(p accessPolicy, now time.Time) *ownerAuthority {
	if a.ownerRealm == "" || p.OwnerRealm != a.ownerRealm || !auditHash(a.ownerEpoch()) || a.directory != nil {
		return nil
	}
	v := &ownerAuthority{realm: a.ownerRealm, epoch: a.ownerEpoch(), accounts: map[string]ownerAccount{}}
	for _, u := range p.Users {
		if u.can(manage) && !u.Revoked && now.Before(u.Expires) {
			v.accounts[u.SubjectRef] = ownerAccount{u.Name, u.Role, u.Expires.UTC()}
		}
	}
	return v
}

// Only a currently registered task can select the owner or the on-call
// route. The kernel and workbench intentionally use different case IDs.
func (a *ownerAuthority) bind(v dispatch.Snapshot, task dispatch.Task) bool {
	key := ownerDemoKey()
	routed := task.Status == "assigned" && task.Assignee == task.Owner || task.Status == "escalated" && task.Assignee == "on-call"
	if !v.Authorized || v.Mode != "synthetic" || v.Round == 0 || v.Grant == 0 || task.Grant != v.Grant ||
		scoped(v.Scope.TenantID, v.Scope.Region, v.Scope.Scope) != key.Scope || task.Check != key.Kind || task.Subject != key.Subject ||
		task.BindingID != key.Binding || task.RouteRef != key.Route || task.Owner != ownerDemoTeam || task.Revision == "" ||
		!auditHash(task.ID) || !auditHash(task.ResultDigest) || (task.Decision != "confirmed_risk" && task.Decision != "reopened") ||
		!routed {
		return false
	}
	kernel := auditID(struct {
		Tenant, Region string
		Scope          ingest.Scope
		Binding        ingest.IngressBinding
	}{v.Scope.TenantID, v.Scope.Region, v.Scope.Scope, ingest.IngressBinding{EndpointID: task.Subject, BindingID: task.BindingID, RouteRef: task.RouteRef}})
	if !auditHash(kernel) || task.CaseID != kernel {
		return false
	}
	a.task, a.round = task, v.Round
	return true
}

func (a *ownerAuthority) exactMaterial(w snapshot, c *Case) bool {
	key := ownerDemoKey()
	id, err := key.id()
	t := a.task
	if err != nil || !confirmedCase(c) || c.ID != id || c.Kind != key.Kind || c.Scope != key.Scope || c.Subject != t.Subject ||
		c.Owner != t.Owner || c.Decision != t.Decision {
		return false
	}
	e := c.Events[0]
	if e.Decision != t.Decision || !e.At.Equal(t.At) || !e.KnownAt.Equal(t.KnownAt) || w.Artifacts[e.Artifact].digest != t.ResultDigest ||
		e.Review != nil && e.Review.KernelCaseID != t.CaseID {
		return false
	}
	match := false
	for _, f := range e.Facts {
		if f.Label == "effective_revision" {
			if match || f.Value != t.Revision {
				return false
			}
			match = true
		}
	}
	return match
}

func (a deliveryAuthority) ownerProof(w snapshot, c *Case, b caseBrief) (*ownerProof, string) {
	o := a.owner
	if o == nil || o.round == 0 {
		return nil, "authority"
	}
	if !b.supported || !o.exactMaterial(w, c) || b.Owner != c.Owner || b.CaseID != c.ID {
		return nil, "evidence"
	}
	t := o.task
	onCall := t.Status == "escalated"
	to, user, mandate := a.ownerMandate(c, onCall)
	if mandate == "" {
		return nil, "authority"
	}
	if b.Assignee != to.Assignee {
		return nil, "assignment"
	}
	e := c.Events[0]
	published, changed := w.inbox.published[e.Artifact], w.inbox.changed[c.ID]
	until := to.Until.UTC()
	if user.Expires.Before(until) {
		until = user.Expires
	}
	binding := &ownerProof{Epoch: o.epoch, SubjectRef: to.SubjectRef, Role: user.Role, Assignee: to.Assignee, Mandate: mandate,
		From: to.From.UTC(), Until: until, Task: t.ID, KernelCase: t.CaseID, Revision: t.Revision, Grant: t.Grant, Round: o.round,
		OnCall: onCall, OwnerDue: t.DueAt.UTC(), Case: c.ID, RiskRound: c.Lifecycle.Round,
		Publication: published.Revision, Change: changed.Revision, Material: t.ResultDigest, Summary: auditID(b)}
	if !binding.valid() {
		return nil, "evidence"
	}
	return binding, ""
}

func (b ownerProof) valid() bool {
	return auditHash(b.Epoch) && auditHash(b.SubjectRef) && auditHash(b.Mandate) && auditHash(b.Task) &&
		auditHash(b.KernelCase) && auditHash(b.Material) && auditHash(b.Summary) && b.Grant > 0 && b.Round > 0 && b.RiskRound > 0 &&
		b.Publication > 0 && b.Change > 0 && b.Revision != "" && !b.OwnerDue.IsZero() && !b.From.IsZero() && b.From.Before(b.Until) &&
		briefRef(b.Assignee) != "" && (principal{Role: b.Role}).can(manage)
}

func (b ownerProof) inTime(now time.Time) bool {
	return !now.Before(b.From) && now.Before(b.Until) && (b.OnCall || now.Before(b.OwnerDue))
}

func (b ownerProof) holder(p principal) bool {
	return p.lease != nil && !p.lease.federated && p.lease.subject == b.SubjectRef && p.Role == b.Role && p.Name == b.Assignee
}

func (t deliveryTrail) ownerRevision() string {
	if t.owner == nil || t.assigned.Revision == 0 || t.accepted.Revision <= t.assigned.Revision {
		return ""
	}
	return auditID(struct {
		Schema             string
		Owner              ownerProof
		Assigned, Accepted uint64
	}{"catchclaw.handoff-receipt/v2", *t.owner, t.assigned.Revision, t.accepted.Revision})
}

func (a deliveryAuthority) authorizeOwner(w snapshot, c *Case, b caseBrief) (*confirmation, string) {
	trail := w.inbox.delivery[c.ID]
	proof, why := a.ownerProof(w, c, b)
	if proof == nil {
		return nil, why
	}
	if trail.owner == nil || *proof != *trail.owner {
		return nil, "stale"
	}
	if w.assignments[c.ID].Status != "acknowledged" || trail.accepted.Revision == 0 {
		return nil, "assigned"
	}
	revision := trail.ownerRevision()
	if !auditHash(revision) || (!proof.inTime(a.now) && trail.receipt.Revision != revision) {
		return nil, "authority"
	}
	return &confirmation{Revision: revision, Owner: true}, ""
}

// Replay uses the grant and recipient recorded at assignment time. Whether
// it still applies is a separate decision against the live task and policy.
func (t *deliveryTrail) applyOwner(r change) error {
	if r.Action == "assign" {
		t.owner, t.accepted = r.Owner, updateStamp{}
		if r.OwnerSubject != "" {
			return errInvalidState
		}
		if b := t.owner; b != nil {
			if !b.valid() || !b.inTime(r.At) || r.CaseID != b.Case || r.Assignment == nil || r.Assignment.Status != "assigned" ||
				r.Assignment.Assignee != b.Assignee || r.Assignment.Round != b.RiskRound ||
				b.Publication >= r.Sequence || b.Change >= r.Sequence || r.Confirmation != nil {
				return errInvalidState
			}
		}
		return nil
	}
	if r.Owner != nil {
		return errInvalidState
	}
	if t.owner == nil || r.Assignment == nil && r.Confirmation == nil {
		if r.OwnerSubject != "" || r.Confirmation != nil && (r.Confirmation.Owner || r.Target == ownerReceiptTarget) {
			return errInvalidState
		}
		return nil
	}
	b := t.owner
	if r.CaseID != b.Case || r.OwnerSubject != b.SubjectRef || r.Actor != b.Assignee || r.Role != b.Role {
		return errInvalidState
	}
	if r.Assignment != nil {
		if r.Action != "acknowledge" || r.Confirmation != nil || r.Assignment.Status != "acknowledged" || r.Assignment.Assignee != b.Assignee ||
			r.Assignment.Round != b.RiskRound || t.accepted.Revision != 0 || !b.inTime(r.At) {
			return errInvalidState
		}
		t.accepted = r.stamp()
		return nil
	}
	revision := t.ownerRevision()
	if !r.Confirmation.Owner || r.Confirmation.Exercise || revision == "" || r.Confirmation.Revision != revision ||
		!b.inTime(r.At) && (r.Action != "brief" || t.receipt.Revision != revision) ||
		r.Action == "acknowledge" && (r.Target != ownerReceiptTarget || t.opened.Stamp.Revision <= t.accepted.Revision) {
		return errInvalidState
	}
	return nil
}
