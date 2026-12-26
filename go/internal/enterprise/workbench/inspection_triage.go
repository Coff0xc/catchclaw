package workbench

import (
	"net/url"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The assignment ID survives an evidence refresh. The version pins the
// complete checked publication, including scope, grant, cutoffs and round.
type inspectionRef struct {
	ID         string `json:"id"`
	Version    string `json:"version"`
	Kind       string `json:"kind"`
	SinceRound uint64 `json:"since_round"`
}

type inspectionSummary struct {
	Unavailable bool   `json:"unavailable,omitempty"`
	Round       uint64 `json:"round,omitempty"`
	Opened      int    `json:"opened,omitempty"`
	Retained    int    `json:"retained,omitempty"`
}

type inspectionQueue struct {
	inspectionSummary
	Rows    []triageRow `json:"rows,omitempty"`
	version string
}

// The engine validates the complete assignment history and replays the plan
// on open. Use only its current publication, never the bounded event tail,
// prior case reports or a similarly named analysis. Caller holds s.mu.
func (s *session) inspectionQueueLocked(p principal) *inspectionQueue {
	v := s.checkState
	if !s.interactive || !p.can(readCases) || s.checks == nil || v.Inspection == nil {
		return nil
	}
	unavailable := &inspectionQueue{inspectionSummary: inspectionSummary{Unavailable: true}}
	plan := s.checks.PreviewInspection(v)
	if s.checkError || !v.ValidEnvelope() || plan == nil || v.Inspection.Report.Revision != plan.Revision ||
		!s.access.scope.includes(v.Scope.TenantID, v.Scope.Region, v.Scope.Environment) {
		return unavailable
	}
	version, err := evidence.HashValue(v.Inspection)
	if err != nil {
		return unavailable
	}
	q := &inspectionQueue{inspectionSummary: inspectionSummary{Round: v.Round}, version: version}
	if !q.project(v.Inspection) {
		return unavailable
	}
	slices.SortStableFunc(q.Rows, func(a, b triageRow) int { return a.band() - b.band() })
	return q
}

// Join once inside the validated inspection. Neither subjects alone nor a
// previous handoff of the same kind can supply a missing assignment.
func (q *inspectionQueue) project(i *dispatch.Inspection) bool {
	report := i.Report
	scope := boundary{report.TenantID, report.Region, report.Environment}
	pending := make(map[[2]string]dispatch.InspectionHandoff, len(i.Handoffs))
	ids := make(map[string]bool, len(i.Handoffs))
	for _, h := range i.Handoffs {
		key := [2]string{h.Kind, h.Subject}
		if h.ID == "" || ids[h.ID] || pending[key].ID != "" || h.Basis == "" || h.Assignee == "" ||
			h.SinceRound == 0 || h.SinceRound > i.Round || h.AssignedAt.IsZero() {
			return false
		}
		pending[key], ids[h.ID] = h, true
	}
	for _, c := range report.Checks {
		for _, item := range c.Items {
			if item.Status == "expected" && item.Assignee == "" {
				continue
			}
			key := [2]string{c.Kind, item.Subject}
			h, ok := pending[key]
			if !ok || h.Assignee != item.Assignee || (item.Status != "confirmed" && item.Status != "pending") {
				return false
			}
			delete(pending, key)
			group := "risk"
			if item.Status == "pending" {
				group = "incomplete"
			} else if c.Kind == "refund" {
				group = "business"
			}
			if h.SinceRound == i.Round {
				q.Opened++
			} else {
				q.Retained++
			}
			q.Rows = append(q.Rows, triageRow{
				Domain: "inspection", Group: group, Scope: scope, At: c.At, KnownAt: report.KnownAt,
				Subject: item.Subject, Owner: item.Owner, Assignee: item.Assignee, Decision: item.Decision, Reason: item.Reason,
				Handoff: &inspectionRef{ID: h.ID, Version: q.version, Kind: h.Kind, SinceRound: h.SinceRound},
			})
		}
	}
	return len(pending) == 0
}

func (q *inspectionQueue) cursor(base string) string {
	if q == nil {
		return base
	}
	// A scheduling error can suppress links without advancing the journal.
	return evidence.HashBytes([]byte(base + "/inspection/" + q.version))
}

func (q *inspectionQueue) matches(values url.Values) bool {
	if q == nil || q.Unavailable || len(values) != 2 || len(values["inspection"]) != 1 ||
		len(values["version"]) != 1 || values.Get("version") != q.version {
		return false
	}
	return slices.ContainsFunc(q.Rows, func(r triageRow) bool { return r.Handoff.ID == values.Get("inspection") })
}
