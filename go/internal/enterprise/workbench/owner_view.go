package workbench

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
)

type ownerView struct {
	TaskID        string    `json:"task_id,omitempty"`
	Due           time.Time `json:"due_at,omitzero"`
	RepairDue     time.Time `json:"repair_due_at,omitzero"`
	OnCall        bool      `json:"on_call"`
	Recipient     string    `json:"recipient,omitempty"`
	Current       bool      `json:"current"`
	CanAssign     bool      `json:"can_assign,omitempty"`
	CanAccept     bool      `json:"can_accept,omitempty"`
	CanDecline    bool      `json:"can_decline,omitempty"`
	RepairOverdue bool      `json:"repair_overdue,omitempty"`
}

func (a deliveryAuthority) ownerView(w snapshot, c *Case, p principal) *ownerView {
	if a.owner == nil || c == nil {
		return nil
	}
	id, err := ownerDemoKey().id()
	if err != nil || c.ID != id {
		return nil
	}
	m := &ownerView{}
	item, active := w.currentHandoff(c)
	if active {
		m.RepairDue = item.Due
		m.RepairOverdue = !a.now.Before(item.Due)
	}
	o := a.owner
	if o.round == 0 || !o.exactMaterial(w, c) {
		return m
	}
	t := o.task
	m.TaskID, m.Due, m.OnCall = t.ID, t.DueAt, t.Status == "escalated"
	to, account, mandate := a.ownerMandate(c, m.OnCall)
	if mandate == "" {
		return m
	}
	m.Recipient = to.Assignee
	holder := p.lease != nil && p.lease.subject == to.SubjectRef && p.Name == to.Assignee && p.Role == account.Role
	m.CanAssign = (m.OnCall || a.now.Before(t.DueAt)) && (holder || p.can(auditAccess))
	b, _ := w.brief(id)
	proof, _ := a.ownerProof(w, c, b)
	trail := w.inbox.delivery[id]
	m.Current = active && proof != nil && trail.owner != nil && *trail.owner == *proof
	m.CanAccept = m.Current && holder && item.Status == "assigned" && proof.inTime(a.now)
	m.CanDecline = m.Current && holder && !m.OnCall && a.now.Before(t.DueAt) &&
		(trail.ownerRevision() == "" || trail.ownerRevision() != trail.receipt.Revision)
	return m
}

// The denominator is every owner task in this scope and round, including
// tasks without a named recipient. Evidence requests remain in Coverage.
type ownerSummary struct {
	Total                     int                    `json:"total"`
	Due                       int                    `json:"due"`
	DuePending                int                    `json:"due_pending"`
	Confirmed                 int                    `json:"confirmed"`
	Pending                   int                    `json:"pending"`
	Unmapped                  int                    `json:"unmapped"`
	Escalated                 int                    `json:"escalated"`
	Late                      int                    `json:"late"`
	UnknownTime               int                    `json:"unknown_time"`
	FromFirstLocalObservation *deliveryTimes         `json:"from_first_local_observation,omitempty"`
	Rows                      map[string]ownerStatus `json:"rows"`
}

type ownerStatus struct {
	Protected   bool      `json:"protected"`
	State       string    `json:"state"`
	Received    time.Time `json:"received_at,omitzero"`
	FirstLocal  time.Time `json:"first_local_observation,omitzero"`
	Elapsed     *int64    `json:"elapsed_ms,omitempty"`
	Late        bool      `json:"late,omitempty"`
	CanDecline  bool      `json:"can_decline,omitempty"`
	CanRedirect bool      `json:"can_redirect,omitempty"`
}

// A frozen gateway observation and the host wall clock have different time
// bases. The first local publication by dispatch is comparable. Never use a
// later repair AppliedAt as the original risk occurrence.
func ownerElapsed(w snapshot, v dispatch.Snapshot, t dispatch.Task, row *deliveryRow) (time.Time, *int64) {
	c := w.byID[row.ID]
	first := w.inbox.published[c.Events[0].Artifact]
	if first.Source != "dispatch" || row.Elapsed == nil || t.IssuedAt.After(row.Assigned) {
		return time.Time{}, nil
	}
	if t.Status == "escalated" {
		known := false
		for _, e := range v.Events {
			if e.Kind == "reassigned" && e.CaseID == t.CaseID && e.Grant == t.Grant && e.Revision == t.Revision {
				known = !e.At.After(row.Assigned)
			}
		}
		if !known {
			return time.Time{}, nil
		}
	}
	return first.At, deliveryDelay(first.At, row.Received)
}

func (a deliveryAuthority) ownerSummary(w snapshot, v checkView, p principal) *ownerSummary {
	if a.owner == nil || !v.Authorized || v.Round == 0 {
		return nil
	}
	out := &ownerSummary{Rows: map[string]ownerStatus{}}
	var elapsed []int64
	for _, t := range v.Tasks {
		if t.Decision != "confirmed_risk" && t.Decision != "reopened" {
			continue
		}
		out.Total++
		due := !a.now.Before(t.DueAt)
		if due {
			out.Due++
		}
		if t.Status == "escalated" {
			out.Escalated++
		}
		key := v.Links[t.ID]
		row := ownerStatus{Protected: t.Subject == ownerDemoSubject, State: "unmapped"}
		d := a.row(w, w.byID[key], p)
		mapped := false
		if d != nil && d.Owner != nil && d.Owner.TaskID == t.ID {
			row.State = d.State
			mapped = d.Owner.Recipient != ""
			row.CanDecline = d.Owner.CanDecline
			if !mapped {
				row.State = "authority"
			}
			if d.State == "received" {
				out.Confirmed++
				row.Received = d.Received
				row.FirstLocal, row.Elapsed = ownerElapsed(w, v.Snapshot, t, d)
				if row.Elapsed == nil {
					out.UnknownTime++
				} else {
					elapsed = append(elapsed, *row.Elapsed)
					row.Late = !d.Received.Before(t.DueAt)
					if row.Late {
						out.Late++
					}
				}
			}
		}
		if !mapped {
			out.Unmapped++
		}
		if row.State != "received" {
			out.Pending++
			if due {
				out.DuePending++
			}
			row.CanRedirect = row.Protected && p.can(auditAccess) && !due && t.Status == "assigned"
		}
		out.Rows[t.ID] = row
	}
	out.FromFirstLocalObservation = summarizeDelivery(elapsed)
	return out
}
