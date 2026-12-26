package workbench

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
)

func (a accessControl) ownerCase(id string) bool {
	if a.ownerRealm == "" {
		return false
	}
	key, err := ownerDemoKey().id()
	return err == nil && id == key
}

// Caller holds the session lock. No second read of the dispatch store and
// no browser-supplied role or time participates in this decision.
func (s *session) deliveryAuthorityLocked(now time.Time) deliveryAuthority {
	if s.access.ownerRealm == "" {
		return s.access.deliveryAuthority()
	}
	a := s.access.deliveryAuthorityAt(now)
	if a.owner != nil {
		for _, task := range s.checkState.Tasks {
			if a.owner.bind(s.checkState, task) {
				break
			}
		}
	}
	return a
}

func (a deliveryAuthority) handoff(w snapshot, p principal, r *change) bool {
	b, ok := w.brief(r.CaseID)
	if !ok || !p.can(manage) || r.Assignment == nil {
		return false
	}
	proof, _ := a.ownerProof(w, w.byID[r.CaseID], b)
	if proof == nil || !proof.inTime(a.now) {
		return false
	}
	if r.Action == "assign" {
		if !p.can(auditAccess) && !proof.holder(p) {
			return false
		}
		r.Owner = proof
		return true
	}
	prior := w.inbox.delivery[r.CaseID].owner
	if r.Action != "acknowledge" || prior == nil || *prior != *proof || !proof.holder(p) {
		return false
	}
	r.OwnerSubject = proof.SubjectRef
	return true
}

func (s *session) canPublishOwnerAssignment(r change, p principal) bool {
	if !s.access.currentAssignment(p, r.Assignment.Assignee) {
		return false
	}
	w := s.current
	w.setAssignment(r.CaseID, *r.Assignment)
	candidate := r
	candidate.Owner, candidate.OwnerSubject = nil, ""
	auth := s.deliveryAuthorityLocked(time.Now().UTC())
	if !auth.handoff(w, p, &candidate) || candidate.OwnerSubject != r.OwnerSubject {
		return false
	}
	if candidate.Owner == nil {
		return r.Owner == nil
	}
	return r.Owner != nil && *candidate.Owner == *r.Owner
}

// The receipt lives in the workbench journal. Dispatch receives only a
// transient comparison for the exact protected current task.
func (a deliveryAuthority) ownerTimer(w snapshot, v dispatch.Snapshot) dispatch.OwnerTimer {
	if a.owner != nil && a.owner.round != 0 {
		id, err := ownerDemoKey().id()
		if err == nil {
			b, ok := w.brief(id)
			if ok {
				proof, _ := a.authorizeOwner(w, w.byID[id], b)
				if proof != nil && proof.Revision == w.inbox.delivery[id].receipt.Revision {
					return v.OwnerTimerFor(a.owner.task.ID)
				}
			}
		}
	}
	return dispatch.OwnerTimer{}
}

func (s *session) ownerControl(cmd *dispatch.Command, now time.Time, p principal) (dispatch.OwnerTimer, error) {
	a := s.deliveryAuthorityLocked(now)
	timer := a.ownerTimer(s.current, s.checkState)
	if cmd == nil || cmd.Action != "reassign" {
		return timer, nil
	}
	for _, t := range s.checkState.Tasks {
		if t.ID != cmd.TaskID || t.Subject != ownerDemoSubject || t.Status != "assigned" {
			continue
		}
		// Dispatch keeps the denial or absence reason. The recipient cannot
		// choose a replacement, reset the repair due date or redirect twice.
		if !timer.Covers(t) && now.Before(t.DueAt) {
			if cmd.Reason == "absent" && p.can(auditAccess) {
				return timer, nil
			}
			if cmd.Reason == "declined" && a.owner != nil && a.owner.task.ID == t.ID {
				id, _ := ownerDemoKey().id()
				b, _ := s.current.brief(id)
				proof, _ := a.ownerProof(s.current, s.current.byID[id], b)
				assigned := s.current.inbox.delivery[id].owner
				if proof != nil && assigned != nil && *proof == *assigned && proof.holder(p) {
					return timer, nil
				}
			}
		}
		return dispatch.OwnerTimer{}, errAccessChanged
	}
	return timer, nil
}
