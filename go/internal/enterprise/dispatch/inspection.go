package dispatch

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inspection"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// An older ingress-only binary must not silently discard the active plan
// on its next tick. Switching back clears the extension and restores v1.
const (
	inspectionSchema = "catchclaw.dispatch-combined/v1"
	IncludeChecks    = "include_checks"
	IngressOnly      = "ingress_only"
)

var errInspection = errors.New("review the current inspection scope, plan and grant")

type InspectionPreview struct {
	inspection.Preview
	Selection string `json:"selection,omitempty"`
}

type Inspection struct {
	Round     uint64              `json:"round"`
	Grant     uint64              `json:"grant"`
	CheckedAt time.Time           `json:"checked_at"`
	Report    inspection.Report   `json:"report"`
	Handoffs  []InspectionHandoff `json:"handoffs"`
}

// A local work item is not a provider receipt, named acceptance, ticket
// acknowledgement or finding disposition.
type InspectionHandoff struct {
	ID         string    `json:"id"`
	Basis      string    `json:"basis"`
	Kind       string    `json:"kind"`
	Subject    string    `json:"subject"`
	Assignee   string    `json:"assignee"`
	SinceRound uint64    `json:"since_round"`
	AssignedAt time.Time `json:"assigned_at"`
}

func (s Snapshot) ValidEnvelope() bool {
	if s.Inspection == nil {
		return s.Schema == Schema
	}
	v := s.Inspection
	return s.Schema == inspectionSchema && s.Authorized && s.Round != 0 && s.Round == v.Round &&
		s.Grant == v.Grant && s.LastAt.Equal(v.CheckedAt) && v.Report.TenantID == s.Scope.TenantID &&
		v.Report.Region == s.Scope.Region && v.Report.Environment == s.Scope.Environment
}

// PreviewInspection does not evaluate sources or change the schedule. The
// choice is a freshness check. The host revalidates the caller separately.
func (e *Engine) PreviewInspection(s Snapshot) *InspectionPreview {
	if e == nil || e.plan == nil || !s.Authorized || s.Scope != e.driver.scope {
		return nil
	}
	preview := e.plan.Preview()
	token, err := evidence.HashValue(struct {
		Inputs       string
		Ingress      string
		Grant, Round uint64
		Active       bool
	}{preview.Revision, e.driver.identity, s.Grant, s.Round, s.Inspection != nil})
	if err != nil {
		return nil
	}
	return &InspectionPreview{Preview: preview, Selection: token}
}

func (e *Engine) selectInspection(s *state, c Command, now time.Time) error {
	preview := e.PreviewInspection(s.Snapshot)
	if preview == nil || c.Selection != preview.Selection || (c.Action == IncludeChecks) == (s.Inspection != nil) {
		return errInspection
	}
	if c.Action == IngressOnly {
		s.dropInspection(now)
		return nil
	}
	s.Inspection = &Inspection{}
	s.Schema = inspectionSchema
	s.log(now, "inspection_enabled", "inspection", preview.Revision)
	return e.run(s, "manual", now, now)
}

func (s *state) dropInspection(now time.Time) {
	if s.Inspection == nil {
		return
	}
	s.log(now, "inspection_disabled", "inspection", s.Inspection.Report.Revision)
	s.Schema, s.Inspection = Schema, nil
}

// Keep one assignment for an unchanged item. A later recurrence starts a
// different assignment, even when the effective version reverts verbatim.
func handoffFor(kind string, item inspection.Item, revision string, grant, round uint64, now time.Time) (InspectionHandoff, error) {
	h := InspectionHandoff{Kind: kind, Subject: item.Subject, Assignee: item.Assignee, SinceRound: round, AssignedAt: now}
	// The report digest includes the current knowledge cutoff and may also
	// contain sibling deployments. Item evidence and decision are scoped.
	item.ReportDigest = ""
	basis, err := evidence.HashValue(item)
	if err != nil {
		return InspectionHandoff{}, err
	}
	// A new runtime read for the same binding, version and requested
	// action refreshes the evidence, not the identity of the open work.
	item.Evidence, item.Revision = nil, ""
	id, err := evidence.HashValue(struct {
		Plan    string
		Grant   uint64
		Handoff InspectionHandoff
		Item    inspection.Item
	}{revision, grant, h, item})
	h.ID, h.Basis = id, basis
	return h, err
}

func (e *Engine) evaluateInspection(s *state) (*Inspection, error) {
	q := e.driver.query(s.Phase)
	report, err := e.plan.Evaluate(context.Background(), q.At, q.KnownAt)
	if err != nil {
		return nil, err
	}
	next := &Inspection{Round: s.Round, Grant: s.Grant, CheckedAt: s.LastAt, Report: report, Handoffs: []InspectionHandoff{}}
	prior := map[[2]string]InspectionHandoff{}
	for _, h := range s.Inspection.Handoffs {
		prior[[2]string{h.Kind, h.Subject}] = h
	}
	for _, group := range report.Checks {
		for _, item := range group.Items {
			if item.Assignee == "" {
				continue
			}
			old, ok := prior[[2]string{group.Kind, item.Subject}]
			makeItem := func(first uint64, at time.Time) (InspectionHandoff, error) {
				return handoffFor(group.Kind, item, report.Revision, s.Grant, first, at)
			}
			if ok && old.SinceRound != 0 && old.SinceRound <= s.Round && !old.AssignedAt.IsZero() {
				h, err := makeItem(old.SinceRound, old.AssignedAt)
				if err != nil {
					return nil, err
				}
				if old.ID == h.ID {
					next.Handoffs = append(next.Handoffs, h)
					continue
				}
			}
			h, err := makeItem(s.Round, s.LastAt)
			if err != nil {
				return nil, err
			}
			next.Handoffs = append(next.Handoffs, h)
		}
	}
	return next, nil
}

// The host commits this projection, its assignment history, and the
// ingress evidence under the same transaction and workspace journal head.
func (e *Engine) inspect(s *state) error {
	next, err := e.evaluateInspection(s)
	if err != nil {
		return err
	}
	before, after := map[string]string{}, map[string]bool{}
	for _, h := range s.Inspection.Handoffs {
		before[h.ID] = h.Basis
	}
	for _, h := range next.Handoffs {
		after[h.ID] = true
	}
	// Audit only opaque references. An ingress-only view after a withdrawal
	// must not redisplay subjects, payment amounts or old assignees.
	for _, h := range s.Inspection.Handoffs {
		if !after[h.ID] {
			s.log(s.LastAt, "inspection_superseded", h.Kind, h.ID)
		}
	}
	for _, h := range next.Handoffs {
		if previous, found := before[h.ID]; !found {
			s.log(s.LastAt, "inspection_assigned", h.Kind, h.ID)
		} else if previous != h.Basis {
			s.log(s.LastAt, "inspection_refreshed", h.Kind, h.ID)
		}
	}
	digest, err := evidence.HashValue(next)
	if err != nil {
		return err
	}
	s.log(s.LastAt, "inspection_checked", "inspection", digest)
	s.Inspection = next
	return nil
}

func (e *Engine) verifyInspection(s *state) error {
	if s.Inspection == nil {
		return nil
	}
	next, err := e.evaluateInspection(s)
	if err != nil || !reflect.DeepEqual(s.Inspection, next) {
		return errInspection
	}
	return nil
}
