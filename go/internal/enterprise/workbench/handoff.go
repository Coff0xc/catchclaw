package workbench

import (
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

type assignment struct {
	Version      uint64    `json:"version"`
	Assignee     string    `json:"assignee"`
	Due          time.Time `json:"due_at"`
	Updated      time.Time `json:"updated_at"`
	Actor        string    `json:"actor"`
	Status       string    `json:"status"`
	Reference    string    `json:"reference"`
	Round        uint64    `json:"round"`
	OwnerRef     string    `json:"owner_ref,omitempty"`
	OwnerPending bool      `json:"owner_pending,omitempty"`
	OwnerChanged bool      `json:"owner_changed,omitempty"` // View only. Never part of a new journal entry.
}

type assignmentCommand struct {
	ExpectedOwner *string   `json:"expected_owner,omitempty"`
	ExpectedRound *uint64   `json:"expected_round,omitempty"`
	Version       uint64    `json:"version"`
	Action        string    `json:"action"`
	Assignee      string    `json:"assignee"`
	Due           time.Time `json:"due_at"`
	Reference     string    `json:"reference"`
}

func (w *snapshot) setAssignment(id string, a assignment) {
	updated := maps.Clone(w.assignments)
	if updated == nil {
		updated = map[string]assignment{}
	}
	updated[id] = a
	w.assignments = updated
	history := maps.Clone(w.history)
	if history == nil {
		history = map[string][]assignment{}
	}
	history[id] = append([]assignment{a}, history[id]...)
	w.history = history
}

func (s *session) handoff(res http.ResponseWriter, req *http.Request) {
	var cmd assignmentCommand
	raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, 4096))
	if err != nil || ingest.DecodeDocument(raw, &cmd) != nil || !ingest.EvidenceReference(cmd.Reference) {
		http.Error(res, "provide a short work reference", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.current
	id := req.PathValue("id")
	c := next.byID[id]
	if c == nil {
		http.NotFound(res, req)
		return
	}
	// The assignment version does not advance when a case reopens.
	// A tab opened before recurrence must not assign the new round.
	if cmd.ExpectedRound != nil && (c.Lifecycle == nil || *cmd.ExpectedRound != c.Lifecycle.Round) {
		http.Error(res, "case round changed, refresh the case", http.StatusConflict)
		return
	}
	item := next.assignments[id]
	if cmd.ExpectedOwner != nil && *cmd.ExpectedOwner != c.Owner || item.OwnerChanged && cmd.ExpectedOwner == nil {
		http.Error(res, "case owner changed, refresh the case", http.StatusConflict)
		return
	}
	if cmd.Version != item.Version {
		http.Error(res, "assignment changed, refresh the case", http.StatusConflict)
		return
	}
	if item.Version >= 256 {
		http.Error(res, "assignment history is full", http.StatusConflict)
		return
	}
	now := time.Now().UTC()
	p := actor(req)
	switch cmd.Action {
	case "assign":
		_, active := next.currentHandoff(c)
		retain := active && s.access.ownerCase(id)
		if retain {
			cmd.Due = item.Due
		}
		if !ingest.EvidenceReference(cmd.Assignee) || !retain && !cmd.Due.After(now) ||
			(s.access.path != "" && !slices.Contains(s.access.assignees(), cmd.Assignee)) {
			http.Error(res, "provide an assignee and future deadline", http.StatusBadRequest)
			return
		}
		item.Assignee, item.Due, item.Status = cmd.Assignee, cmd.Due.UTC(), "assigned"
		if c.Kind == "ingress" || c.Kind == "supply" {
			item.OwnerRef, item.OwnerPending, item.OwnerChanged = c.Owner, c.Owner == "", false
		}
	case "acknowledge":
		if item.OwnerChanged || item.Status != "assigned" || (s.access.path != "" && p.Name != item.Assignee) ||
			(c.Lifecycle != nil && item.Round != c.Lifecycle.Round) {
			http.Error(res, "only the current assignee can acknowledge this round", http.StatusConflict)
			return
		}
		item.Status = "acknowledged"
	default:
		http.Error(res, "unsupported handoff action", http.StatusBadRequest)
		return
	}
	if c.Lifecycle != nil {
		item.Round = c.Lifecycle.Round
	}
	item.Version++
	item.Updated, item.Actor, item.Reference = now, p.Name, cmd.Reference
	next.setAssignment(id, item)
	record := logChange(p, cmd.Action, id, item.Assignee)
	record.Assignment = &item
	if s.access.ownerCase(id) && !s.deliveryAuthorityLocked(now).handoff(next, p, &record) {
		http.Error(res, "check the current owner assignment, evidence and grant", http.StatusConflict)
		return
	}
	if err := s.commit(next, record); err != nil {
		http.Error(res, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(res, item)
}

func (s *session) activityLog(res http.ResponseWriter, _ *http.Request) {
	state := s.read()
	recent := slices.Clone(state.audit)
	slices.Reverse(recent)
	writeJSON(res, struct {
		Total   uint64     `json:"total"`
		Entries []activity `json:"entries"`
	}{state.sequence, recent})
}
