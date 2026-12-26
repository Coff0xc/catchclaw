package ticket

import (
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func (s *queueData) find(id string) *QueueItem {
	for i := range s.Items {
		if s.Items[i].Assignment.ItemID == id {
			return &s.Items[i]
		}
	}
	return nil
}

// Update all safety holds, even if only one new assignment can be staged.
// A recurrence on one deployment does not cancel its neighbors.
func (q *Queue) Prepare(now time.Time, exchange []byte, report Report, limit int) error {
	return q.prepare(now, exchange, report, limit, "")
}

func (q *Queue) prepare(now time.Time, exchange []byte, report Report, limit int, workspaceRef string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.update(now, func(s *queueData) error {
		p, err := PrepareInput(exchange, report, s.Directory)
		if err != nil {
			return err
		}
		if limit < 1 || limit > MaxBatch || now.Before(p.summary.KnownAt) {
			return ErrScope
		}
		if workspaceRef != "" {
			_, expected, err := s.workspaceHandoff(exchange, p)
			if err != nil || expected != workspaceRef || s.Paused {
				return errHandoff
			}
		}
		for _, next := range p.items {
			if !now.Before(next.Until) {
				return errInactive
			}
			item := s.find(next.Assignment.ItemID)
			// A pre-existing standalone delivery cannot be retrospectively
			// attributed to a workbench export, even for identical originals.
			if workspaceRef != "" && item != nil && item.WorkspaceRef != workspaceRef {
				return errHandoff
			}
			if item != nil && item.Status == "superseded" {
				return errors.New("obsolete ticket evidence")
			}
			if item == nil {
				next.WorkspaceRef = workspaceRef
				if err := s.replace(next); err != nil {
					return err
				}
				s.Items = append(s.Items, next)
				item = &s.Items[len(s.Items)-1]
				s.log(item.Status, item)
			}
			if item.Status == "backlog" && limit > 0 {
				limit--
				item.Status = "pending_approval"
				s.log(item.Status, item)
			}
		}
		s.Source = &p.summary
		return nil
	})
}

func (s *queueData) replace(next QueueItem) error {
	for i := range s.Items {
		old := &s.Items[i]
		if old.Review.CaseID != next.Review.CaseID || old.Status == "superseded" {
			continue
		}
		if old.Assignment.DeploymentID != next.Assignment.DeploymentID || old.Assignment.BindingID != next.Assignment.BindingID ||
			old.KnownAt.After(next.KnownAt) || old.Review.Round > next.Review.Round ||
			old.Assignment.Round > next.Assignment.Round && next.Assignment.Round != 0 {
			return errors.New("deployment or case generation regressed")
		}
		if old.PlanID == next.PlanID {
			if next.PlanRevision < old.PlanRevision || next.PlanRevision == old.PlanRevision && old.Binding != next.Binding {
				return errors.New("plan changed without a new revision")
			}
		} else if next.Review.Round <= old.Review.Round {
			return errors.New("a replacement plan requires the next case round")
		}
		old.Status = "superseded"
		s.log(old.Status, old)
	}
	return nil
}

// Approve consumes a separately registered approval. A partially matching
// batch must not leave even its first assignment authorized.
func (q *Queue) Approve(now time.Time, a QueueApproval) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.update(now, func(s *queueData) error {
		d := s.Directory
		digest, err := evidence.HashValue(a)
		if err != nil || a.Schema != ApprovalSchema || !refs(a.ID) || a.Scope != s.Scope || a.Requester != d.Requester ||
			a.Approver != d.Approver || a.Approver == a.Requester || len(a.Assignments) < 1 || len(a.Assignments) > MaxBatch ||
			!validTime(a.IssuedAt) || !validTime(a.Until) || a.IssuedAt.After(now) || !now.Before(a.Until) ||
			d.Approvals[a.ID] != digest || s.Paused {
			return errInactive
		}
		prior, seen := s.Grants[a.ID]
		if seen && (prior.Digest != digest || !prior.RevokedAt.IsZero()) {
			return errInactive
		}
		used := map[string]bool{}
		for _, line := range a.Assignments {
			item := s.find(line.ItemID)
			if used[line.ItemID] || item == nil || line != item.Assignment || item.Binding != a.Binding ||
				a.IssuedAt.Before(item.KnownAt) || a.Until.After(item.Until) || a.Approver == line.Owner ||
				a.Approver == line.Backup || item.Status == "superseded" {
				return ErrScope
			}
			used[line.ItemID] = true
			if seen {
				if item.ApprovalID != a.ID {
					return errInactive
				}
				continue
			}
			if item.Status != "pending_approval" {
				return errInactive
			}
			item.ApprovalID, item.Recipient, item.Status = a.ID, line.Owner, "approved"
			s.log("approved", item)
		}
		s.Grants[a.ID] = grantRecord{Approval: a, Digest: digest}
		return nil
	})
}

func (s *queueData) mayTransfer(i *QueueItem) bool {
	g, ok := s.Grants[i.ApprovalID]
	if !ok || !g.RevokedAt.IsZero() || s.Paused || !s.At.Before(i.Until) || !s.At.Before(g.Approval.Until) ||
		s.At.Before(g.Approval.IssuedAt) || g.Approval.Binding != i.Binding || g.Digest != s.Directory.Approvals[i.ApprovalID] {
		return false
	}
	for _, a := range g.Approval.Assignments {
		if a == i.Assignment && (i.Recipient == a.Owner || i.Recipient == a.Backup) {
			return true
		}
	}
	return false
}

func (q *Queue) Control(now time.Time, action, id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.update(now, func(s *queueData) error {
		if action != "revoke" && id != "" {
			return ErrScope
		}
		switch action {
		case "pause", "resume":
			if s.Paused != (action == "pause") {
				s.Paused = action == "pause"
				s.log(action, nil)
			}
		case "revoke":
			if _, ok := s.Directory.Approvals[id]; !ok {
				return ErrScope
			}
			g := s.Grants[id]
			if !g.RevokedAt.IsZero() {
				return nil
			}
			g.RevokedAt = now
			s.Grants[id] = g
			s.History = append(s.History, QueueEvent{At: now, Kind: "approval_revoked", ApprovalID: id})
			for i := range s.Items {
				item := &s.Items[i]
				if item.ApprovalID == id && item.Status != "superseded" {
					item.Status = "revoked"
					s.log(item.Status, item)
				}
			}
		case "reconcile":
			// The receiver was read before applying this command.
		case "timeout":
			if s.Paused {
				return errInactive
			}
			for i := range s.Outbox {
				h := &s.Outbox[i]
				item := s.find(h.ItemID)
				if item != nil && item.Status == "delivered" && item.DeliveryID == h.ID && h.Reply == "" &&
					!now.Before(h.DueAt) && s.mayTransfer(item) {
					s.reply(item, h, "timeout")
				}
			}
		case "rollback":
			for i := range s.Items {
				item := &s.Items[i]
				switch item.Status {
				case "backlog", "pending_approval", "approved", "reserved":
					item.Status = "withdrawn"
					s.log(item.Status, item)
				}
			}
			s.Paused, s.Retired = true, true
			s.log("retired", nil)
		default:
			return errors.New("unknown queue control")
		}
		return nil
	})
}
