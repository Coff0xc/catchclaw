package workbench

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const draftActivity = "crm-drafts"

// The optional comparison derives its examples entirely from built-in CRM
// exports. Neither an upload nor an operator preference can add an expected
// answer, a template or an action to the plan.
func crmDraftSource(name string) ([]byte, remediation.Plan, risk.Case, error) {
	raw, err := crmreview.Scenario(name)
	if err != nil {
		return nil, remediation.Plan{}, risk.Case{}, err
	}
	r, err := crmreview.Evaluate(raw)
	return raw, r.Plan, r.Baseline, err
}

type draftCommand struct {
	Revision string `json:"revision"`
	ReportID string `json:"report_id"`
	RowID    string `json:"row_id"`
	Choice   string `json:"choice"`
}

// Keep only local preference evidence in the workspace. Reconstruct the
// actual draft and verify against the frozen basis before each new choice.
type draftDecision struct {
	draftCommand
	Basis   string `json:"basis_ref"`
	Receipt string `json:"receipt_id"`
}

type draftEntry struct {
	draftDecision
	At          time.Time `json:"at"`
	actor       reader
	sequence    uint64
	publication uint64
}

type draftLog struct {
	source      string
	publication uint64
	entries     []draftEntry
}

type draftView struct {
	Source   string                  `json:"source_digest"`
	Input    string                  `json:"input_revision"`
	Revision string                  `json:"revision"`
	Report   remediation.DraftReport `json:"report"`
	History  []draftEntry            `json:"history"`
}

func (l draftLog) personal(p principal) []draftEntry {
	rows := []draftEntry{}
	for _, e := range l.entries {
		if e.actor == (reader{p.Name, p.Role}) {
			rows = append(rows, e)
		}
	}
	slices.Reverse(rows)
	return rows
}

func (l draftLog) revision(p principal) string {
	previous := uint64(0)
	for i := len(l.entries) - 1; i >= 0; i-- {
		if l.entries[i].actor == (reader{p.Name, p.Role}) {
			previous = l.entries[i].sequence
			break
		}
	}
	return auditID(struct {
		Source, Name, Role    string
		Publication, Previous uint64
	}{l.source, p.Name, p.Role, l.publication, previous})
}

func (l *draftLog) apply(r change) error {
	if r.Analysis != nil && r.Analysis.Module == "crm" {
		l.source, l.publication = r.Analysis.Digest, r.Sequence
	}
	if r.Draft == nil {
		if r.Action == "analysis" && r.Target == draftActivity {
			return errInvalidState
		}
		return nil
	}
	d := r.Draft
	p := principal{Name: r.Actor, Role: r.Role}
	if r.Action != "analysis" || r.Target != draftActivity || !p.can(manage) || r.Actor == "" ||
		r.Analysis != nil || r.Confirmation != nil || r.CaseID != "" || r.Added != 0 || r.Assignment != nil ||
		!auditHash(l.source) || l.publication == 0 || r.Sequence <= l.publication || len(l.entries) >= 256 ||
		!auditHash(d.Basis) || !auditHash(d.Receipt) || !auditHash(d.ReportID) || !ingest.EvidenceReference(d.RowID) ||
		(d.Choice != "baseline" && d.Choice != "suggestion" && d.Choice != "dismiss") || d.Revision != l.revision(p) {
		return errInvalidState
	}
	l.entries = append(slices.Clip(l.entries), draftEntry{*d, r.At, reader{p.Name, p.Role}, r.Sequence, l.publication})
	return nil
}

func (s *session) draftView(ctx context.Context, p principal) (draftView, error) {
	w := s.read()
	selected := w.analyses["crm"]
	r, ok := selected.report.(crmreview.Report)
	missing := errors.New("load the matching synthetic CRM sample before comparing drafts")
	if !ok || !p.can(manage) || !s.allowsTemplate(modules["crm"]) || selected.digest == "" ||
		selected.digest != w.drafts.source || w.drafts.publication == 0 {
		return draftView{}, missing
	}
	digest, err := evidence.HashJSON(selected.raw)
	if err != nil {
		return draftView{}, missing
	}
	report, err := remediation.EvaluateDrafts(ctx, crmDraftSource)
	if err != nil || !report.ReadOnly || report.Scope != r.Baseline.Scope ||
		!s.access.scope.includes(report.Scope.TenantID, report.Scope.Region, report.Scope.Environment) ||
		!slices.ContainsFunc(report.Rows, func(row remediation.DraftRow) bool { return row.SourceDigest == digest && row.PlanRef == r.Plan.ID }) {
		return draftView{}, missing
	}
	return draftView{Source: digest, Input: selected.digest, Report: report, Revision: w.drafts.revision(p), History: w.drafts.personal(p)}, nil
}

func (s *session) compareDrafts(res http.ResponseWriter, req *http.Request) {
	v, err := s.draftView(req.Context(), actor(req))
	if err != nil {
		http.Error(res, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(res, v)
}

func (s *session) chooseDraft(res http.ResponseWriter, req *http.Request) {
	var cmd draftCommand
	raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, 1024))
	digest, hashErr := evidence.HashJSON(raw)
	if err != nil || hashErr != nil || ingest.DecodeDocument(raw, &cmd) != nil || auditID(cmd) != digest ||
		!auditHash(cmd.ReportID) || !auditHash(cmd.Revision) || !ingest.EvidenceReference(cmd.RowID) {
		http.Error(res, "choose a current comparison row", http.StatusBadRequest)
		return
	}
	p := actor(req)
	v, err := s.draftView(req.Context(), p)
	if err != nil || v.Report.ID != cmd.ReportID {
		http.Error(res, "reload the CRM comparison", http.StatusConflict)
		return
	}
	receipt, err := v.Report.Choose(cmd.RowID, cmd.Choice)
	if err != nil {
		http.Error(res, "unavailable draft preference", http.StatusBadRequest)
		return
	}
	d := draftDecision{cmd, receipt.BasisRef, receipt.ID}
	s.mu.Lock()
	defer s.mu.Unlock()
	log := s.current.drafts
	v.History = log.personal(p)
	if log.source != v.Input || log.revision(p) != cmd.Revision {
		if log.source == v.Input && len(v.History) > 0 && v.History[0].publication == log.publication && v.History[0].draftDecision == d {
			v.Revision = log.revision(p)
			writeJSON(res, v)
			return
		}
		http.Error(res, "comparison changed, reload first", http.StatusConflict)
		return
	}
	if len(log.entries) >= 256 {
		http.Error(res, "local preference history is full", http.StatusConflict)
		return
	}
	record := logChange(p, "analysis", "", draftActivity)
	record.Draft = &d
	if err := s.commit(s.current, record); err != nil {
		http.Error(res, err.Error(), http.StatusInternalServerError)
		return
	}
	v.History = s.current.drafts.personal(p)
	v.Revision = s.current.drafts.revision(p)
	writeJSON(res, v)
}
