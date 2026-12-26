package workbench

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/priority"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// An operator can import just the contexts. The CLI additionally needs the
// original reports so it can rebuild the trusted side of the join locally.
type priorityInput struct {
	priority.Input
	Reports []json.RawMessage `json:"reports,omitempty"`
}

type priorityView struct {
	priority.Report
	current map[string]priorityPosition
}

type priorityPosition struct {
	index   int
	binding priority.Binding
}

func priorityModule() module {
	return module{
		sample:   func() []byte { raw, _ := priorityScenario("default"); return raw },
		scenario: priorityScenario, transient: true, dependsOnCases: true,
		evaluate: evaluatePriorities,
	}
}

func evaluatePriorities(raw []byte, w snapshot) (analysis, error) {
	var b priorityInput
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &b) != nil || len(b.Reports) > maxReports {
		return analysis{}, errors.New("expected bounded synthetic priority contexts")
	}
	original, e1 := evidence.HashJSON(raw)
	typed, e2 := evidence.HashValue(b)
	if e1 != nil || e2 != nil || original != typed {
		return analysis{}, errors.New("ambiguous priority input")
	}
	scope := boundary(b.Scope)
	if !scope.valid() {
		return analysis{}, errors.New("expected a single priority scope")
	}
	if len(b.Reports) > 0 {
		files := make([]Artifact, len(b.Reports))
		for i, doc := range b.Reports {
			files[i] = Artifact{Filename: fmt.Sprintf("priority-%d.json", i), Raw: doc}
		}
		isolated, err := (snapshot{}).merge(files)
		if err != nil {
			return analysis{}, errors.New("invalid original priority reports")
		}
		for _, c := range isolated.Cases {
			if !scope.allows(c.Scope) {
				return analysis{}, errors.New("priority reports outside one scope")
			}
		}
		// Embedded reports never populate the workspace. In an existing
		// scope only current case evidence may determine a live priority.
		if !w.hasPriorityScope(scope) {
			w = isolated
		} else {
			for _, c := range isolated.Cases {
				if w.caseHistoryDigest(w.byID[c.ID]) != isolated.caseHistoryDigest(&c) {
					return analysis{}, errors.New("embedded priority reports differ from the current workspace")
				}
			}
		}
	}
	anchors, err := w.priorityAnchors(scope)
	if err != nil {
		return analysis{}, err
	}
	result, err := priority.Evaluate(b.Input, anchors)
	if err != nil {
		return analysis{}, err
	}
	view := priorityView{Report: result, current: make(map[string]priorityPosition, len(result.Decisions))}
	for _, a := range anchors {
		view.current[a.CaseID] = priorityPosition{binding: a.Binding}
	}
	for i, d := range result.Decisions {
		p := view.current[d.CaseID]
		p.index = i
		view.current[d.CaseID] = p
	}
	return analysis{scope: scope, at: b.At, knownAt: b.KnownAt, report: view}, nil
}

func (w snapshot) hasPriorityScope(scope boundary) bool {
	for _, c := range w.Cases {
		if scope.allows(c.Scope) {
			return true
		}
	}
	return false
}

// Pin the precondition of a concurrent upload without depending on mutable
// assignments, read receipts or the order in which the reports arrived.
func (w snapshot) priorityRevision() string {
	if len(w.Cases) == 0 {
		return ""
	}
	keys := make([]string, 0, len(w.Cases))
	for i := range w.Cases {
		c := &w.Cases[i]
		keys = append(keys, c.ID+"="+w.caseHistoryDigest(c))
	}
	hash, _ := evidence.HashValue(keys)
	return hash
}

func (w snapshot) priorityFor(c Case) *priority.Decision {
	v, ok := w.analyses["priority"].report.(priorityView)
	if !ok || c.Lifecycle == nil || !boundary(v.Scope).allows(c.Scope) {
		return nil
	}
	p, ok := v.current[c.ID]
	active := w.byID[c.ID]
	if !ok || active == nil || active.Lifecycle == nil || active.Scope != c.Scope || active.Subject != c.Subject ||
		active.Kind != c.Kind || active.Lifecycle.Round != c.Lifecycle.Round {
		return nil
	}
	d := v.Decisions[p.index]
	// Re-resolve the active case. A stale caller can hold a previous snapshot
	// whose artifacts are still available in the new workspace.
	if p.binding.Round != active.Lifecycle.Round || p.binding.Connector != active.Scope.Connector ||
		d.Risk != active.Lifecycle.Risk || d.Owner != active.Owner || p.binding.CaseDigest != w.caseHistoryDigest(active) {
		return nil
	}
	return &d
}

// Do not serve a cached decision after a new repair, rollback or late fact.
// An isolated CLI-style bundle can still be previewed in an empty workspace.
func (w snapshot) priorityReport() *priority.Report {
	v, ok := w.analyses["priority"].report.(priorityView)
	if !ok {
		return nil
	}
	report := v.Report
	if w.hasPriorityScope(boundary(v.Scope)) {
		report.Decisions = make([]priority.Decision, 0, len(v.Decisions))
		for _, d := range v.Decisions {
			if c := w.byID[d.CaseID]; c != nil && w.priorityFor(*c) != nil {
				report.Decisions = append(report.Decisions, d)
			}
		}
	}
	return &report
}

func (s *session) priorityTemplate(res http.ResponseWriter, req *http.Request) {
	w := s.read()
	var selected *Case
	if id := req.PathValue("id"); id != "" {
		selected = w.byID[id]
	} else if len(w.Cases) > 0 {
		selected = &w.Cases[0]
	}
	if selected == nil || !s.access.scope.allows(selected.Scope) {
		http.Error(res, "load an original case in the current scope first", http.StatusConflict)
		return
	}
	scope := boundary{selected.Scope.TenantID, selected.Scope.Region, selected.Scope.Environment}
	anchors, err := w.priorityAnchors(scope)
	if err != nil {
		http.Error(res, "cannot bind the current case evidence", http.StatusConflict)
		return
	}
	b := blankPriorityInput(scope, anchors)
	old := w.analyses["priority"]
	if old.scope == scope && (old.at.After(b.At) || old.knownAt.After(b.KnownAt)) {
		b.At = laterPriorityTime(b.At, old.at)
		b.KnownAt = laterPriorityTime(b.KnownAt, old.knownAt)
		for i := range b.Contexts {
			b.Contexts[i].Window = catalog.Window{ValidFrom: b.At, ValidUntil: b.At.Add(time.Hour), KnownAt: b.KnownAt}
		}
	}
	res.Header().Set("Content-Disposition", `attachment; filename="priority-context.json"`)
	res.Header().Set("Cache-Control", "no-store")
	writeJSON(res, b)
}

func laterPriorityTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func blankPriorityInput(scope boundary, anchors []priority.Anchor) priorityInput {
	b := priorityInput{Input: priority.Input{Schema: priority.InputSchema, Mode: "synthetic", Scope: catalog.Scope(scope)}}
	for _, a := range anchors {
		b.At = laterPriorityTime(b.At, a.At)
		b.KnownAt = laterPriorityTime(b.KnownAt, a.KnownAt)
	}
	for _, a := range anchors {
		b.Contexts = append(b.Contexts, priority.Context{
			Binding: a.Binding, Sensitivity: "unknown", Criticality: "unknown",
			Window: catalog.Window{ValidFrom: b.At, ValidUntil: b.At.Add(time.Hour), KnownAt: b.KnownAt},
		})
	}
	return b
}
