package dispatch

import (
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	ArchiveReceipt = "archive_receipt"
	MaxPastChecks  = 128
)

// PastCheck freezes the request exactly as it left the active queue. A later
// delivery is a separate fact, never a replacement for the original verdict.
type PastCheck struct {
	Round        uint64           `json:"round"`
	Window       string           `json:"window"`
	SupersededAt time.Time        `json:"superseded_at"`
	Task         Task             `json:"task"`
	Receipt      *ArchivedReceipt `json:"receipt,omitempty"`
}

// ArchivedReceipt contains references and times only. ReceivedAt is the local
// dispatcher clock. ObservedAt and KnownAt come from the synthetic evidence.
type ArchivedReceipt struct {
	ReceivedAt  time.Time `json:"received_at"`
	ObservedAt  time.Time `json:"observed_at"`
	KnownAt     time.Time `json:"known_at"`
	LagMS       int64     `json:"lag_ms"`
	Digest      string    `json:"digest"`
	SourceRun   string    `json:"source_run_ref"`
	Observation string    `json:"observation_ref"`
}

// Preserve the original dispatch/v1 request identity, including the scheduled
// window. Several overdue windows may be issued at the same wall-clock time.
func (t Task) requestID(scope Scope, window string, grant, round uint64) (string, error) {
	return evidence.HashValue(struct {
		Scope                         Scope
		Case, Check, Revision, Window string
		Grant, Round                  uint64
	}{scope, t.CaseID, t.Check, t.Revision, window, grant, round})
}

func (s *state) retainPastChecks(now time.Time) {
	if s.Round == 0 || s.Window == "" {
		return
	}
	for _, t := range s.Tasks {
		if t.Grant == s.Grant && t.Check == "ingress" && pendingExternal(t) {
			s.PastChecks = append(s.PastChecks, PastCheck{Round: s.Round, Window: s.Window, SupersededAt: now, Task: t})
		}
	}
	if n := len(s.PastChecks) - MaxPastChecks; n > 0 {
		s.PastOmitted += uint64(n)
		s.PastChecks = s.PastChecks[n:]
	}
}

func (s *state) pastCheck(c Command) *PastCheck {
	for i := range s.PastChecks {
		p := &s.PastChecks[i]
		if c.Receipt != nil && c.ArchiveRound == p.Round && p.Task.ID == c.Receipt.TaskID {
			return p
		}
	}
	return nil
}

func (p PastCheck) boundTo(v Snapshot) bool {
	t := p.Task
	if !v.Authorized || v.Mode != "synthetic" || v.Grant == 0 || t.Grant != v.Grant ||
		p.Round == 0 || p.Round >= v.Round || t.Check != "ingress" || t.Revision == "" || !pendingExternal(t) {
		return false
	}
	id, err := t.requestID(v.Scope, p.Window, t.Grant, p.Round)
	if err != nil || id != t.ID {
		return false
	}
	// Consult the active queue only to disqualify a changed binding or grant.
	// It must never supply missing request data or the receipt deadline.
	return slices.ContainsFunc(v.Tasks, func(active Task) bool {
		return active.Grant == t.Grant && active.ID != t.ID && active.CaseID == t.CaseID &&
			active.Check == t.Check && active.Subject == t.Subject && active.BindingID == t.BindingID &&
			active.RouteRef == t.RouteRef && active.Revision == t.Revision
	})
}

func (p PastCheck) validClock(v Snapshot, now time.Time) bool {
	t := p.Task
	window, err := time.Parse(time.RFC3339Nano, p.Window)
	if err != nil || window.IsZero() || window.After(t.IssuedAt) || t.IssuedAt.IsZero() ||
		t.At.IsZero() || t.KnownAt.IsZero() || !t.ExpiresAt.Equal(t.IssuedAt.Add(receiptLifetime)) ||
		p.SupersededAt.Before(t.IssuedAt) || v.LastAt.Before(p.SupersededAt) || now.Before(v.LastAt) {
		return false
	}
	return len(v.Events) == 0 || !now.Before(v.Events[len(v.Events)-1].At)
}

// ArchiveStatus projects availability at the server clock, without changing
// any persisted result. Every write independently rechecks the same bounds.
func (p PastCheck) ArchiveStatus(v Snapshot, now time.Time) string {
	switch {
	case p.Receipt != nil:
		return "received"
	case !p.validClock(v, now) || !p.boundTo(v):
		return "unavailable"
	case !now.Before(p.Task.ExpiresAt):
		return "expired"
	default:
		return "waiting"
	}
}

// ExampleArchive returns a command for a retained request. It never falls
// back to the current task when a reference is stale or absent.
func ExampleArchive(v Snapshot, id string, now time.Time) (Command, bool) {
	// The bundled example represents a single run. Once an earlier delivery
	// for that endpoint is on file, require a separate export for other rows.
	if slices.ContainsFunc(v.PastChecks, func(p PastCheck) bool {
		return p.Task.Subject == "unobserved-mcp" && p.Receipt != nil
	}) {
		return Command{}, false
	}
	for _, p := range v.PastChecks {
		if p.Task.ID != id || p.ArchiveStatus(v, now) != "waiting" {
			continue
		}
		v.Tasks = []Task{p.Task}
		if c, ok := ExampleReceipt(v); ok {
			c.Action, c.ArchiveRound = ArchiveReceipt, p.Round
			return c, true
		}
	}
	return Command{}, false
}

func (d *ingressSource) originalPhase(t Task) (string, error) {
	external, gateway := d.byRole["external"], d.byRole["gateway"]
	if external.ID == "" || gateway.ID == "" || !slices.ContainsFunc(t.Requests, func(r Request) bool {
		return r.Role == "external" && r.SourceID == external.ID && r.Assignee == external.AuthorityRef
	}) || !slices.ContainsFunc(t.Requests, func(r Request) bool {
		return r.Role == "gateway" && r.SourceID == gateway.ID && r.Assignee == gateway.AuthorityRef &&
			r.Status == "reported" && !r.ObservedAt.IsZero() && !r.ObservedAt.After(t.At)
	}) {
		return "", errors.New("historical request lacks registered sources or gateway time")
	}
	for _, phase := range []string{phaseDiscovery, phaseRepair, phaseFollow} {
		q := d.query(phase)
		if q.At.Equal(t.At) && q.KnownAt.Equal(t.KnownAt) {
			return phase, nil
		}
	}
	return "", errors.New("historical source window is unknown")
}

func (d *ingressSource) archive(s *state, c Command, now time.Time) error {
	p := s.pastCheck(c)
	if p == nil || s.Scope != d.scope || c.Receipt.Grant != s.Grant ||
		!p.boundTo(s.Snapshot) || !p.validClock(s.Snapshot, now) || !now.Before(p.Task.ExpiresAt) {
		return errors.New("historical request unavailable, changed or expired")
	}
	t := p.Task
	id, err := d.caseID(ingest.IngressBinding{EndpointID: t.Subject, BindingID: t.BindingID, RouteRef: t.RouteRef})
	if err != nil || id != t.CaseID {
		return errors.New("historical binding mismatch")
	}
	digest, err := evidence.HashValue(*c.Receipt)
	if err != nil {
		return err
	}
	if p.Receipt != nil {
		if digest == p.Receipt.Digest {
			return nil
		}
		return errors.New("conflicting historical receipt")
	}
	phase, err := d.originalPhase(t)
	if err != nil {
		return err
	}
	// Validate with the normal evaluator but discard all candidate reports,
	// assessments and run bookkeeping. No input reaches Submitted or Tasks.
	probe := state{Snapshot: Snapshot{Phase: phase}, RunHashes: maps.Clone(s.RunHashes)}
	checked, err := d.supplement(&probe, t, *c.Receipt)
	if err != nil {
		return err
	}
	for _, req := range checked.Requests {
		if req.Role != "external" || req.Status != "reported" || req.ObservedAt.IsZero() ||
			req.Run == "" || len(req.Observations) != 1 || req.Observations[0] == "" {
			continue
		}
		if slices.ContainsFunc(s.PastChecks, func(old PastCheck) bool {
			return old.Receipt != nil && old.Receipt.SourceRun == req.Run
		}) {
			return errors.New("source run already archived against a different request")
		}
		p.Receipt = &ArchivedReceipt{ReceivedAt: now, ObservedAt: req.ObservedAt, KnownAt: c.Receipt.KnownAt,
			LagMS: now.Sub(t.IssuedAt).Milliseconds(), Digest: digest, SourceRun: req.Run, Observation: req.Observations[0]}
		s.Sequence++
		s.Events = append(s.Events, Event{Sequence: s.Sequence, At: now, Kind: "receipt_archived",
			Subject: t.Subject, Reason: "historical_only", TaskID: t.ID, CaseID: t.CaseID, Revision: t.Revision,
			Assignee: req.Assignee, Grant: t.Grant, Round: p.Round, ArchiveDigest: digest})
		return nil
	}
	return errors.New("historical receipt lacks one independently verified observation")
}
