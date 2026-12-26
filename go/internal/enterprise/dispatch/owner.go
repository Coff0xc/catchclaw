package dispatch

import (
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// OwnerTimer is an in-process comparison for an already authorized, durable
// workspace receipt. It is never a source receipt, wire command or second
// persistent record. The zero value treats all owner tasks as pending.
type OwnerTimer struct {
	scope          Scope
	grant, round   uint64
	taskID, digest string
}

// OwnerTimerFor pins the task from the same snapshot the host verified.
// A missing observation or an unregistered lead has no owner clock to stop.
func (v Snapshot) OwnerTimerFor(id string) OwnerTimer {
	if v.Authorized && v.Grant > 0 && v.Round > 0 && id != "" {
		for _, t := range v.Tasks {
			if t.ID == id && t.Grant == v.Grant && evidence.IsHash(t.ResultDigest) &&
				(t.Decision == "confirmed_risk" || t.Decision == "reopened") && (t.Status == "assigned" || t.Status == "escalated") {
				digest, err := evidence.HashValue(t)
				if err == nil {
					return OwnerTimer{v.Scope, v.Grant, v.Round, id, digest}
				}
			}
		}
	}
	return OwnerTimer{}
}

func (v *OwnerTimer) Covers(t Task) bool {
	if v == nil || v.taskID == "" || v.taskID != t.ID || t.Grant != v.grant {
		return false
	}
	digest, err := evidence.HashValue(t)
	return err == nil && digest == v.digest
}

// AdvanceWithOwner is reserved for an attached workspace with a transaction
// join. The host rechecks its receipt at publication. The offline CLI and
// independent worker APIs cannot submit an owner timer.
func (e *Engine) AdvanceWithOwner(cmd *Command, now time.Time, owner OwnerTimer, join Join) (Snapshot, error) {
	if !e.shared || join == nil {
		return Snapshot{}, errors.New("a shared workspace transaction is required")
	}
	var c Command
	if cmd != nil {
		c = *cmd
		if err := c.validate(); err != nil {
			return Snapshot{}, err
		}
	}
	return e.update(c, now.UTC(), join, &owner)
}

func (s *state) bindResult(t *Task, report any) error {
	if s.owner == nil || t.Status != "assigned" {
		return nil
	}
	digest, err := evidence.HashValue(report)
	if err != nil {
		return err
	}
	t.ResultDigest = digest
	return nil
}
