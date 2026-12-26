package workbench

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/priority"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const triageSize = 25

// Keep case identity and independent analysis findings in distinct lanes.
// The order expresses follow-up urgency, not a normalized probability.
var triageOrder = []string{"recurrence", "business", "risk", "limit", "evaluation", "incomplete", "review", "monitor"}

type triageFilter struct {
	Revision     string    `json:"revision"`
	Page         int       `json:"page"`
	Domain       string    `json:"domain"`
	Group        string    `json:"group"`
	Scope        *boundary `json:"scope"`
	Search       string    `json:"search"`
	MissingOwner bool      `json:"missing_owner"`
}

func (q triageFilter) valid() bool {
	if q.Page < 0 || q.Page > 1000000 || q.Page > 0 && q.Revision == "" ||
		q.Revision != "" && len(q.Revision) != len(evidence.HashPrefix)+64 || utf8.RuneCountInString(q.Search) > 160 {
		return false
	}
	if q.Domain != "" && q.Domain != "cases" && q.Domain != "inspection" {
		if _, ok := modules[q.Domain]; !ok {
			return false
		}
	}
	if q.Scope != nil && (q.Scope.TenantID == "" || q.Scope.Region == "" || q.Scope.Environment == "") {
		return false
	}
	return q.Group == "" || slices.Contains(triageOrder, q.Group)
}

type triageRow struct {
	Handoff    *inspectionRef     `json:"handoff,omitempty"`
	Deployment string             `json:"deployment,omitempty"`
	Priority   *priority.Decision `json:"priority,omitempty"`
	Domain     string             `json:"domain"`
	Group      string             `json:"group"`
	Scope      boundary           `json:"scope"`
	At         time.Time          `json:"at"`
	KnownAt    time.Time          `json:"known_at"`
	Subject    string             `json:"subject"`
	Context    string             `json:"context,omitempty"`
	Owner      string             `json:"owner,omitempty"`
	Assignee   string             `json:"assignee,omitempty"`
	Decision   string             `json:"decision"`
	Reason     string             `json:"reason,omitempty"`
	Label      *catalog.Text      `json:"label,omitempty"`
	CaseID     string             `json:"case_id,omitempty"`
	TargetID   string             `json:"target_id,omitempty"`
}

type triageWindow struct {
	Domain    string `json:"domain"`
	Loaded    bool   `json:"loaded"`
	Transient bool   `json:"transient"`
	Signals   int    `json:"signals"`
}

type triagePage struct {
	Inspection  *inspectionSummary `json:"inspection_queue,omitempty"`
	Prioritized int                `json:"prioritized,omitempty"`
	Revision    string             `json:"revision"`
	Page        int                `json:"page"`
	Size        int                `json:"size"`
	Cases       int                `json:"cases"`
	Signals     int                `json:"signals"`
	Unowned     int                `json:"unowned"`
	Gaps        int                `json:"gaps"`
	Matched     int                `json:"matched"`
	Windows     []triageWindow     `json:"windows"`
	Scopes      []boundary         `json:"scopes"`
	Rows        []triageRow        `json:"rows"`
}

// A journal head alone survives restart, while redacted, transient
// projections disappear. Bind page cursors to both parts of this snapshot.
func (w snapshot) triageRevision() string {
	parts := []string{w.head}
	for _, k := range slices.Sorted(maps.Keys(w.analyses)) {
		parts = append(parts, k, w.analyses[k].digest)
	}
	return evidence.HashBytes([]byte(strings.Join(parts, "/")))
}

func (q triageFilter) matches(r triageRow) bool {
	if q.Domain != "" && q.Domain != r.Domain || q.Group != "" && q.Group != r.Group ||
		q.Scope != nil && *q.Scope != r.Scope || q.MissingOwner && r.Owner != "" {
		return false
	}
	if q.Search == "" {
		return true
	}
	fields := []string{r.Subject, r.Deployment, r.Context, r.Owner, r.Assignee, r.Decision, r.Reason, r.CaseID, r.TargetID, r.Scope.TenantID, r.Scope.Region, r.Scope.Environment}
	if r.Handoff != nil {
		fields = append(fields, r.Handoff.Kind)
	}
	if d := r.Priority; d != nil {
		fields = append(fields, d.Lane, d.Control, d.Sensitivity, d.Criticality)
		fields = append(fields, d.Reasons...)
		fields = append(fields, d.Gaps...)
	}
	if r.Label != nil {
		fields = append(fields, r.Label.EN, r.Label.ZH)
	}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q.Search) {
			return true
		}
	}
	return false
}

// Keep every existing group (and its filter) intact. Within each rank,
// traverse in the original group order. With no applicable context this
// produces exactly the pre-priority order, including across page boundaries.
func (r triageRow) band() int {
	if d := r.Priority; d != nil && d.Rank >= 1 && d.Rank <= 4 {
		return d.Rank - 1
	}
	switch r.Group {
	case "recurrence", "business":
		return 0
	case "risk":
		return 1
	case "monitor":
		return 3
	default:
		return 2
	}
}

func (w snapshot) triage(q triageFilter) triagePage {
	return w.triageWithChecks(q, nil, w.triageRevision())
}

func (w snapshot) triageWithChecks(q triageFilter, queue *inspectionQueue, revision string) triagePage {
	q.Search = strings.ToLower(strings.TrimSpace(q.Search))
	out := triagePage{Revision: revision, Page: q.Page, Size: triageSize, Cases: len(w.Cases), Scopes: []boundary{}, Rows: []triageRow{}}
	seen := map[boundary]bool{}
	addScope := func(b boundary) {
		if !seen[b] {
			seen[b] = true
			out.Scopes = append(out.Scopes, b)
		}
	}
	var bands [4]map[string][]triageRow
	for i := range bands {
		bands[i] = make(map[string][]triageRow)
	}
	collect := func(row triageRow) {
		if row.Group == "incomplete" {
			out.Gaps++
		}
		if row.Owner == "" {
			out.Unowned++
		}
		if row.Priority != nil {
			out.Prioritized++
		}
		if q.matches(row) {
			groups := bands[row.band()]
			groups[row.Group] = append(groups[row.Group], row)
			out.Matched++
		}
	}
	var deployments map[string]string
	if q.Search != "" && (q.Domain == "" || q.Domain == "cases") {
		deployments = w.endpointDeployments()
	}
	for _, c := range w.Cases {
		scope := boundary{c.Scope.TenantID, c.Scope.Region, c.Scope.Environment}
		addScope(scope)
		_, group := rank(c.Summary)
		row := triageRow{Domain: "cases", Group: group, Priority: w.priorityFor(c), Subject: c.Subject, Context: c.Context, Owner: c.Owner, CaseID: c.ID,
			Scope: scope, At: c.At, KnownAt: c.Events[0].KnownAt, Decision: c.Decision, Reason: c.Kind}
		if id := deployments[c.ID]; id != "" && strings.Contains(strings.ToLower(id), q.Search) {
			row.Deployment = id
		}
		if h := c.AdvisoryHold; h != nil {
			row.Label = &h.Label
		}
		if a, ok := w.assignments[c.ID]; ok && !a.OwnerChanged && (a.Round == 0 || a.Round == c.Lifecycle.Round) {
			row.Assignee = a.Assignee
		}
		collect(row)
	}
	for _, name := range slices.Sorted(maps.Keys(modules)) {
		a, ok := w.analyses[name]
		window := triageWindow{Domain: name, Loaded: ok, Transient: modules[name].transient}
		if ok {
			addScope(a.scope)
			a.eachSignal(func(row triageRow) {
				row.Domain, row.Scope, row.At, row.KnownAt = name, a.scope, a.at, a.knownAt
				window.Signals++
				collect(row)
			})
		}
		out.Signals += window.Signals
		out.Windows = append(out.Windows, window)
	}
	if queue != nil {
		out.Inspection = &queue.inspectionSummary
		for _, row := range queue.Rows {
			addScope(row.Scope)
			collect(row)
		}
	} else if q.Domain == "inspection" {
		out.Inspection = &inspectionSummary{Unavailable: true}
	}
	skip := q.Page * triageSize
	for _, groups := range bands {
		for _, key := range triageOrder {
			rows := groups[key]
			if skip >= len(rows) {
				skip -= len(rows)
				continue
			}
			count := min(triageSize-len(out.Rows), len(rows)-skip)
			out.Rows = append(out.Rows, rows[skip:skip+count]...)
			if len(out.Rows) == triageSize {
				return out
			}
			skip = 0
		}
	}
	return out
}

// POST keeps searches for task and owner references out of URL histories.
// The operation only reads a published snapshot and never updates the inbox.
func (s *session) searchTriage(res http.ResponseWriter, req *http.Request) {
	var q triageFilter
	if req.Method == http.MethodPost {
		raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, 4096))
		if err != nil || ingest.DecodeDocument(raw, &q) != nil || !q.valid() {
			http.Error(res, "invalid triage filter", http.StatusBadRequest)
			return
		}
	}
	s.mu.RLock()
	w := s.current
	queue := s.inspectionQueueLocked(actor(req))
	s.mu.RUnlock()
	revision := queue.cursor(w.triageRevision())
	if q.Revision != "" && q.Revision != revision {
		http.Error(res, "workspace changed, refresh the list", http.StatusConflict)
		return
	}
	writeJSON(res, w.triageWithChecks(q, queue, revision))
}
