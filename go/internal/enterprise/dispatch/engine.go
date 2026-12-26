package dispatch

import (
	"errors"
	"fmt"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Apply executes one operator command. Supplying request_id makes replay safe
// across restarts and rejects reuse of the same ID with different parameters.
func (e *Engine) Apply(c Command, now time.Time) (Snapshot, error) {
	return e.ApplyTo(c, now, nil)
}

func (e *Engine) ApplyTo(c Command, now time.Time, join Join) (Snapshot, error) {
	if err := c.validate(); err != nil {
		return Snapshot{}, err
	}
	return e.update(c, now.UTC(), join, nil)
}

// Tick is independent of any UI. At most eight due windows are drained in one
// call. If a host has been offline, NextAt remains due until all are accounted for.
func (e *Engine) Tick(now time.Time) (Snapshot, error) {
	return e.TickTo(now, nil)
}

func (e *Engine) TickTo(now time.Time, join Join) (Snapshot, error) {
	return e.update(Command{}, now.UTC(), join, nil)
}

func (c Command) validate() error {
	if c.RequestID != "" && !ingest.EvidenceReference(c.RequestID) || c.Reason != "" && !ingest.EvidenceReference(c.Reason) {
		return errors.New("request and reason must be opaque identifiers")
	}
	if c.Action != IncludeChecks && c.Action != IngressOnly && c.Selection != "" {
		return errInspection
	}
	switch c.Action {
	case IncludeChecks, IngressOnly:
		if !evidence.IsHash(c.Selection) || c.Reason != "" {
			return errInspection
		}
	case ClaimedGateway:
		if c.Receipt == nil || c.Reason != "" {
			return errors.New("a scoped gateway receipt is required")
		}
	case ArchiveReceipt:
		if c.ArchiveRound == 0 || c.Receipt == nil || c.Reason != "" {
			return errors.New("a historical receipt requires its original round and request")
		}
	case "manual", "change", "repair", "follow", "resume", "pause", "revoke", "claim", "exclude", "observe", "receipt", "reassign":
	case "enable":
		if c.IntervalSeconds < 0 || c.IntervalSeconds > 86400 {
			return errors.New("interval must be 1–86400 seconds or omitted")
		}
	default:
		return errors.New("unknown dispatch action")
	}
	if (c.Action != "enable" && c.IntervalSeconds != 0) || (c.Action != "claim" && c.Claim != nil) ||
		(c.Action != "claim" && c.Action != "exclude" && c.LeadID != "") || (c.Action != "reassign" && c.TaskID != "") ||
		(c.Action != ArchiveReceipt && c.ArchiveRound != 0) || (c.Action != "receipt" && c.Action != ArchiveReceipt && c.Action != ClaimedGateway && c.Receipt != nil) ||
		(c.Action != "observe" && c.Action != "change" && c.Observation != nil) {
		return errors.New("parameters do not belong to the requested action")
	}
	return nil
}

func (e *Engine) update(c Command, now time.Time, join Join, owner *OwnerTimer) (Snapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if now.IsZero() {
		return Snapshot{}, errors.New("dispatch requires a nonzero clock")
	}
	s, err := e.decode()
	if err != nil {
		return Snapshot{}, err
	}
	if !s.Authorized && c.Action != "resume" {
		if c.Action == "" || c.Action == "revoke" {
			return s.public(), nil
		}
		return Snapshot{}, errors.New("dispatch authorization revoked")
	}
	if !s.currentGrant(c) {
		return Snapshot{}, errors.New("source grant is no longer active")
	}
	if owner != nil && *owner != s.OwnerTimerFor(owner.taskID) {
		return Snapshot{}, errors.New("the verified owner task changed")
	}
	s.owner = owner
	hash := ""
	if c.RequestID != "" {
		hash, err = evidence.HashValue(c)
		if err != nil {
			return Snapshot{}, err
		}
		same, err := e.replayed(c.RequestID, hash)
		if err != nil {
			return Snapshot{}, err
		}
		if same {
			return s.public(), nil
		}
	}
	previous := s.Sequence
	offset := len(s.Reports)
	if err := e.advance(&s, c, now); err != nil {
		return Snapshot{}, err
	}
	if err := e.persist(&s, previous, c.RequestID, hash, func(tx *bolt.Tx, digest string) error {
		if join == nil {
			return nil
		}
		return join(tx, s.Reports[offset:], digest)
	}); err != nil {
		return Snapshot{}, err
	}
	return s.public(), nil
}

func (s *state) currentGrant(c Command) bool {
	return (c.Receipt == nil || c.Receipt.Grant == s.Grant) && (c.Observation == nil || c.Observation.Grant == s.Grant)
}

// Both dispatch modes compute the same candidate on an isolated state.
func (e *Engine) advance(s *state, c Command, now time.Time) error {
	// Reconciliation is a historical write only. It cannot sweep current
	// deadlines, transfer an owner, create an observation or run a check.
	if c.Action == ArchiveReceipt {
		return e.driver.archive(s, c, now)
	}
	// One targeted readback cannot sweep deadlines on unrelated tasks.
	if c.Action == ClaimedGateway {
		return e.driver.reconcileGateway(s, c.Receipt, now)
	}
	if s.Authorized && c.Action != "revoke" {
		s.sweep(now)
	}
	if err := e.execute(s, c, now); err != nil {
		return err
	}
	s.count()
	return nil
}

func (e *Engine) execute(s *state, c Command, now time.Time) error {
	run := func(trigger string, window time.Time) error {
		return e.run(s, trigger, window, now)
	}
	switch c.Action {
	case "":
		for n := 0; s.Enabled && !s.NextAt.After(now) && n < 8; n++ {
			if err := run("periodic", s.NextAt); err != nil {
				return err
			}
			s.NextAt = s.NextAt.Add(time.Duration(s.IntervalSeconds) * time.Second)
		}
	case IncludeChecks, IngressOnly:
		return e.selectInspection(s, c, now)
	case "enable":
		interval := c.IntervalSeconds
		if interval == 0 {
			interval = s.IntervalSeconds
		}
		if s.Enabled && s.IntervalSeconds == interval {
			return nil
		}
		s.Enabled, s.IntervalSeconds, s.NextAt = true, interval, now.Add(time.Duration(interval)*time.Second)
		s.log(now, "enabled", s.Scope.Connector, fmt.Sprintf("%ds", interval))
		if s.Phase == phaseReady {
			return run("periodic", now)
		}
	case "pause":
		if s.Enabled {
			s.Enabled, s.NextAt = false, time.Time{}
			s.log(now, "paused", s.Scope.Connector, c.Reason)
		}
	case "revoke":
		s.dropInspection(now)
		s.Enabled, s.Authorized, s.NextAt = false, false, time.Time{}
		s.Grant++
		s.Submitted = map[string]Receipt{}
		s.log(now, "revoked", s.Scope.Connector, c.Reason)
	case "resume":
		if !s.Authorized {
			s.Authorized = true
			s.log(now, "authorized", s.Scope.Connector, c.Reason)
			if s.Phase != phaseReady {
				return run("resume", now)
			}
		}
	case "manual":
		return run("manual", now)
	case "change":
		phase, key, err := e.driver.change(s, c.Observation)
		if err != nil {
			return err
		}
		if s.ChangeKey == key {
			return nil
		}
		s.Phase, s.ChangeKey = phase, key
		s.log(now, "change_received", s.Scope.Connector, key)
		return run("change", now)
	case "repair":
		if s.Phase == phaseReady {
			return errors.New("run discovery before verifying a change")
		}
		if s.Phase == phaseDiscovery {
			s.Phase = phaseRepair
			return run("repair", now)
		}
	case "follow":
		if s.Phase == phaseFollow {
			return nil
		}
		if s.Phase != phaseRepair {
			return errors.New("verify a repair before its follow-up")
		}
		s.Phase = phaseFollow
		return run("follow", now)
	case "observe", "claim", "exclude":
		if err := e.driver.manageLead(s, c, now); err != nil {
			return err
		}
		if c.Action == "claim" {
			return run("claim", now)
		}
	case "receipt":
		return e.driver.accept(s, c.Receipt, now)
	case "reassign":
		i := slices.IndexFunc(s.Tasks, func(t Task) bool { return t.ID == c.TaskID })
		if i < 0 || !s.Tasks[i].waiting() || s.owner.Covers(s.Tasks[i]) || c.Reason == "" {
			return errors.New("reassignment needs an active task and a reason code")
		}
		s.escalate(i, now, c.Reason)
	}
	return nil
}

// A driver translates locally registered source data into checks. Scheduling,
// task identity, timeout handoff and audit do not depend on a specific schema.
func (e *Engine) run(s *state, trigger string, window, now time.Time) error {
	driver := e.driver
	s.retainPastChecks(now)
	if s.Phase == phaseReady {
		s.Phase = phaseDiscovery
	}
	s.Round++
	s.LastAt = now
	s.Window = window.UTC().Format(time.RFC3339Nano)
	s.log(now, "round_started", trigger, s.Window)
	tasks, err := driver.evaluate(s, now)
	if err != nil {
		return err
	}
	old := make(map[string]Task, len(s.Tasks))
	for _, t := range s.Tasks {
		old[t.CaseID] = t
	}
	seen := make(map[string]bool, len(tasks))
	for i := range tasks {
		t := &tasks[i]
		if seen[t.CaseID] || t.CaseID == "" || t.Assignee == "" {
			return errors.New("each check requires a unique scoped case and an assignee")
		}
		seen[t.CaseID] = true
		t.ID, err = t.requestID(s.Scope, s.Window, s.Grant, s.Round)
		if err != nil {
			return err
		}
		t.Trigger, t.IssuedAt, t.Grant = trigger, now, s.Grant
		t.DueAt, t.ExpiresAt = now.Add(escalationDelay), now.Add(receiptLifetime)
		prior, exists := old[t.CaseID]
		if exists && prior.Grant == t.Grant {
			for j := range t.Requests {
				req := &t.Requests[j]
				for _, prev := range prior.Requests {
					if req.Role != prev.Role || req.SourceID != prev.SourceID || req.Status == "reported" {
						continue
					}
					req.LastValidAt = prev.LastValidAt
					if prev.Status == "reported" {
						req.LastValidAt = prev.ObservedAt
					}
					if !prev.MissingSince.IsZero() {
						req.MissingSince = prev.MissingSince
					}
				}
			}
		}
		same := exists && prior.Grant == t.Grant && prior.Decision == t.Decision && prior.Reason == t.Reason && prior.Revision == t.Revision
		if same && t.waiting() && !s.owner.Covers(prior) {
			// Frequent successful polls must not postpone an unresolved handoff.
			t.Status, t.DueAt, t.Assignee, t.Overdue = prior.Status, prior.DueAt, prior.Assignee, prior.Overdue
		}
		s.record(now, "checked", *t, t.Decision)
		if !same {
			kind := t.Status
			if t.Decision == "reopened" {
				kind = "reopened"
			}
			s.record(now, kind, *t, t.Reason)
		}
	}
	for _, oldTask := range s.Tasks {
		if !seen[oldTask.CaseID] {
			s.record(now, "binding_retired", oldTask, "inventory_changed")
		}
	}
	s.Tasks = tasks
	if err := driver.collectLeads(s, now); err != nil {
		return err
	}
	if s.Inspection != nil {
		if err := e.inspect(s); err != nil {
			return err
		}
	}
	s.count()
	s.log(now, "round_complete", trigger, fmt.Sprintf("%d/%d", s.Coverage.Verified, s.Coverage.Total))
	return nil
}

func (t Task) waiting() bool { return t.Status == "assigned" || t.Status == "needs_evidence" }

func (s *state) escalate(i int, now time.Time, why string) {
	t := &s.Tasks[i]
	t.Status, t.Assignee = "escalated", backup
	s.record(now, "reassigned", *t, why)
}

func (s *state) sweep(now time.Time) {
	for i, t := range s.Tasks {
		if t.Overdue || now.Before(t.DueAt) || s.owner.Covers(t) {
			continue
		}
		if t.waiting() {
			s.Tasks[i].Overdue = true
			s.escalate(i, now, "timeout")
		} else if t.Status == "escalated" {
			s.Tasks[i].Overdue = true
			s.record(now, "overdue", t, "timeout")
		}
	}
	for i, l := range s.Leads {
		if l.Status == "excluded" && !now.Before(l.ExcludedUntil) {
			s.Leads[i].Status, s.Leads[i].Reason, s.Leads[i].ExcludedUntil = "pending", "exclusion_expired", time.Time{}
			s.log(now, "exclusion_expired", l.Subject, l.EvidenceRef)
		}
	}
}

// PreviewPausedSweep runs only the deadline part of the first local tick.
// Detached slices keep the verified snapshot immutable. The returned events
// describe proposed changes only and are never appended to the engine log.
func (v Snapshot) PreviewPausedSweep(now time.Time, owner OwnerTimer) []Event {
	if v.Enabled || !v.Authorized || now.IsZero() {
		return nil
	}
	s := state{Snapshot: Snapshot{Grant: v.Grant, Round: v.Round,
		Tasks: slices.Clone(v.Tasks), Leads: slices.Clone(v.Leads)}, owner: &owner}
	s.sweep(now.UTC())
	return s.Events
}

func (s *state) count() {
	var c Coverage
	for _, t := range s.Tasks {
		c.Total++
		switch t.Decision {
		case "needs_evidence", "unknown", "conflicting_reports":
			c.Pending++
		case "expected", "ready_to_close", "fixed", "unaffected", "satisfied":
			c.Expected++
		default:
			c.Confirmed++
		}
		if t.Overdue {
			c.Overdue++
		}
	}
	c.Verified = c.Total - c.Pending
	for _, l := range s.Leads {
		if l.Status == "pending" {
			c.Unclaimed++
		}
	}
	s.Coverage = c
}

func (s *state) log(now time.Time, kind, subject, reason string) {
	s.record(now, kind, Task{Subject: subject}, reason)
}

func (s *state) record(now time.Time, kind string, t Task, reason string) {
	s.Sequence++
	s.Events = append(s.Events, Event{Sequence: s.Sequence, At: now, Kind: kind, Subject: t.Subject, Reason: reason,
		TaskID: t.ID, CaseID: t.CaseID, Revision: t.Revision, Assignee: t.Assignee, Grant: s.Grant, Round: s.Round})
}
