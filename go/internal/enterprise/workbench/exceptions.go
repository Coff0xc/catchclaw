package workbench

import (
	"cmp"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exceptions"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type exceptionLedger = exceptions.Ledger

type exceptionRecord struct {
	ReportCount int               `json:"report_count"`
	Record      exceptions.Record `json:"record"`
}

// Rebuild the case as it was at this journal entry. Reports added later
// can invalidate a standing exception without invalidating its history.
func (w snapshot) exceptionSubject(id string, count int) (exceptions.Subject, error) {
	return w.exceptionSubjectAt(id, count, false)
}

func (w snapshot) exceptionSubjectAt(id string, count int, legacy bool) (exceptions.Subject, error) {
	c := w.byID[id]
	if c == nil || count < 1 || count > len(w.Artifacts) {
		return exceptions.Subject{}, errInvalidState
	}
	if count < len(w.Artifacts) {
		before := Case{Summary: Summary{ID: c.ID, Kind: c.Kind, Scope: c.Scope, Subject: c.Subject, Context: c.Context}}
		for _, e := range c.Events {
			n, err := strconv.Atoi(strings.TrimPrefix(e.Artifact, "r"))
			if err != nil || n < 1 {
				return exceptions.Subject{}, errInvalidState
			}
			if n <= count {
				before.Events = append(before.Events, e)
			}
		}
		if len(before.Events) == 0 {
			return exceptions.Subject{}, errInvalidState
		}
		partial := Workspace{Cases: []Case{before}, Artifacts: w.Artifacts}
		partial.finish()
		c = &partial.Cases[0]
	}
	if c.Lifecycle == nil || len(c.Events) == 0 {
		return exceptions.Subject{}, errInvalidState
	}
	// All supporting artifacts, including equal-time evidence and late
	// arrivals, are bound. Filenames and unrelated reports have no effect.
	digests := make([]string, 0, len(c.Events))
	for _, e := range c.Events {
		digest := w.Artifacts[e.Artifact].digest
		if !evidence.IsHash(digest) {
			return exceptions.Subject{}, errInvalidState
		}
		digests = append(digests, digest)
	}
	slices.Sort(digests)
	ref, err := evidence.HashValue(slices.Compact(digests))
	if err != nil {
		return exceptions.Subject{}, errInvalidState
	}
	owner := c.Owner
	if legacy {
		owner = c.Events[0].legacyOwner
	}
	s := exceptions.Subject{
		CaseID: c.ID, Round: c.Lifecycle.Round, EvidenceRef: ref,
		Scope:    risk.Scope{TenantID: c.Scope.TenantID, Region: c.Scope.Region, Environment: c.Scope.Environment, Connector: c.Scope.Connector},
		OwnerRef: owner, AssigneeRef: owner,
		Confirmed: c.Lifecycle.Risk == risk.Confirmed && !c.Lifecycle.Conflict && !c.Lifecycle.CloseRecommended,
	}
	if a, ok := w.assignments[id]; ok {
		s.AssignmentVersion = a.Version
		if a.OwnerChanged {
			s.AssigneeRef = ""
			return s, nil
		}
		s.AssigneeRef = a.Assignee
		s.Acknowledged = a.Round == s.Round && a.Status == "acknowledged"
	}
	return s, nil
}

func (w *snapshot) setException(id string, ledger exceptionLedger) {
	next := maps.Clone(w.exceptions)
	if next == nil {
		next = map[string]exceptionLedger{}
	}
	next[id] = ledger
	w.exceptions = next
}

func (w *snapshot) restoreException(record change) error {
	entry := record.Exception
	if entry == nil || record.Action != "exception" || record.Actor == "" || (record.Role != "operator" && record.Role != "admin") ||
		!entry.Record.At.Equal(record.At) || record.Target != entry.Record.Input.Request.Kind {
		return errInvalidState
	}
	id := record.CaseID
	subject, err := w.exceptionSubject(id, entry.ReportCount)
	// Old journals can contain a fully verified exception for the former
	// baseline owner. Reconstruct that exact historical subject for replay
	// only. The live evaluation always uses currentExceptionSubject.
	if err == nil && subject.OwnerRef != entry.Record.Input.Subject.OwnerRef {
		subject, err = w.exceptionSubjectAt(id, entry.ReportCount, true)
	}
	// A historical revision belongs to its recorded approval. The live
	// projection below uses the current policy and never imports this value.
	subject.AssigneeRevision = entry.Record.Input.Subject.AssigneeRevision
	if err != nil || subject != entry.Record.Input.Subject {
		return errInvalidState
	}
	next, err := exceptions.Restore(w.exceptions[id], entry.Record)
	if err != nil {
		return errInvalidState
	}
	w.setException(id, next)
	return nil
}

// An explicit handoff also requires a current local operator. The synthetic
// approver is independently checked against the imported authority record.
func (s *session) currentExceptionSubject(w snapshot, id string, operators map[string]string) (exceptions.Subject, error) {
	subject, err := w.exceptionSubject(id, len(w.Artifacts))
	if err != nil || !s.access.scope.allows(w.byID[id].Scope) {
		return exceptions.Subject{}, errInvalidState
	}
	if subject.AssignmentVersion != 0 && subject.Acknowledged && s.access.path != "" {
		subject.AssigneeRevision = operators[subject.AssigneeRef]
		subject.Acknowledged = subject.AssigneeRevision != ""
	}
	return subject, nil
}

func (s *session) getException(res http.ResponseWriter, req *http.Request) {
	w, id := s.read(), req.PathValue("id")
	subject, err := s.currentExceptionSubject(w, id, s.access.operatorRevisions())
	if err != nil {
		http.NotFound(res, req)
		return
	}
	r, err := exceptions.Evaluate(w.exceptions[id], subject, time.Now())
	if err != nil {
		http.Error(res, "exception review unavailable", http.StatusConflict)
		return
	}
	writeJSON(res, r)
}

func (s *session) exceptionQueue(res http.ResponseWriter, _ *http.Request) {
	rows, err := s.exceptionsAt(s.read(), time.Now())
	if err != nil {
		http.Error(res, "exception queue unavailable", http.StatusConflict)
		return
	}
	writeJSON(res, rows)
}

func (s *session) exceptionsAt(w snapshot, now time.Time) ([]exceptions.Report, error) {
	operators := s.access.operatorRevisions()
	rows := make([]exceptions.Report, 0, len(w.exceptions))
	for id, ledger := range w.exceptions {
		subject, err := s.currentExceptionSubject(w, id, operators)
		if err != nil {
			return nil, err
		}
		r, err := exceptions.Evaluate(ledger, subject, now)
		if err != nil {
			return nil, err
		}
		rows = append(rows, r)
	}
	slices.SortFunc(rows, func(a, b exceptions.Report) int {
		if a.ReviewDue != b.ReviewDue {
			if a.ReviewDue {
				return -1
			}
			return 1
		}
		return cmp.Or(a.ReviewAt.Compare(b.ReviewAt), cmp.Compare(a.CaseID, b.CaseID))
	})
	return rows, nil
}

func (s *session) exampleException(res http.ResponseWriter, req *http.Request) {
	w, id := s.read(), req.PathValue("id")
	subject, err := s.currentExceptionSubject(w, id, s.access.operatorRevisions())
	if err != nil {
		http.NotFound(res, req)
		return
	}
	if a := w.assignments[id]; a.OwnerChanged || a.Status == "acknowledged" && a.Round == subject.Round && !subject.Acknowledged {
		http.Error(res, "confirm a current assignee before updating the exception", http.StatusConflict)
		return
	}
	raw, err := exceptions.Scenario(req.PathValue("scenario"), subject, w.exceptions[id].Version(), time.Now())
	if err != nil {
		http.NotFound(res, req)
		return
	}
	res.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = res.Write(raw)
}

func (s *session) applyException(res http.ResponseWriter, req *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(res, req.Body, exceptions.MaxInputBytes))
	if err != nil || len(raw) == 0 {
		http.Error(res, "provide one synthetic exception record up to 16 KiB", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next, id := s.current, req.PathValue("id")
	subject, err := s.currentExceptionSubject(next, id, s.access.operatorRevisions())
	if err != nil {
		http.NotFound(res, req)
		return
	}
	if a := next.assignments[id]; a.OwnerChanged || a.Status == "acknowledged" && a.Round == subject.Round && !subject.Acknowledged {
		http.Error(res, "confirm a current assignee before updating the exception", http.StatusConflict)
		return
	}
	record := logChange(actor(req), "exception", id, "")
	previous := next.exceptions[id]
	ledger, err := exceptions.Update(previous, subject, raw, record.At)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, exceptions.ErrConflict) {
			code = http.StatusConflict
		}
		http.Error(res, err.Error(), code)
		return
	}
	r, err := exceptions.Evaluate(ledger, subject, record.At)
	if err != nil {
		http.Error(res, "exception review unavailable", http.StatusConflict)
		return
	}
	if ledger.Version() != previous.Version() {
		last, _ := ledger.Last()
		record.Target = r.Kind
		record.Exception = &exceptionRecord{ReportCount: len(next.Artifacts), Record: last}
		next.setException(id, ledger)
		if err := s.commit(next, record); err != nil {
			http.Error(res, "exception not saved", http.StatusInternalServerError)
			return
		}
	}
	writeJSON(res, r)
}
