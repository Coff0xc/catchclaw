package workbench

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

type analysisWindow struct {
	At        time.Time `json:"at"`
	KnownAt   time.Time `json:"known_at"`
	Scope     boundary  `json:"scope"`
	Transient bool      `json:"transient"`
}

type overview struct {
	Inspection       *inspectionQueue          `json:"inspection_queue,omitempty"`
	Coverage         *caseCoverage             `json:"case_coverage,omitempty"`
	Delivery         *deliverySummary          `json:"delivery,omitempty"`
	MissingTemporary []string                  `json:"missing_temporary,omitempty"`
	Exercises        []guidedPlan              `json:"exercises,omitempty"`
	ExceptionCount   int                       `json:"exception_count,omitempty"`
	Notices          []notice                  `json:"notices"`
	Last             *updateStamp              `json:"last,omitempty"`
	Checks           *checkView                `json:"checks,omitempty"`
	Analyses         map[string]analysisWindow `json:"analyses"`
	Assets           *catalog.Summary          `json:"assets,omitempty"`
	Sources          []catalog.SourceStatus    `json:"sources,omitempty"`
}

// Return the case list and the corresponding check round from one committed
// snapshot, even when a scheduler tick publishes during a page load.
func (s *session) overviewSnapshot(include bool, p principal) (snapshot, *overview) {
	if !include {
		return s.read(), nil
	}
	s.mu.RLock()
	w := s.current
	var auth deliveryAuthority
	if p.can(manage) {
		auth = s.deliveryAuthorityLocked(time.Now().UTC())
	}
	var checks *checkView
	queue := s.inspectionQueueLocked(p)
	if s.checks != nil {
		v := s.checkViewLocked()
		// The queue carries only routing fields. Leave detailed evidence and
		// payment amounts on the authorized Checks page.
		v.Inspection = nil
		checks = &v
	}
	s.mu.RUnlock()
	o := &overview{ExceptionCount: len(w.exceptions), Notices: w.noticesFor(p, auth), Checks: checks, Analyses: map[string]analysisWindow{}}
	o.Inspection = queue
	// Use the bounded recent journal only for reminders. Expired results
	// cannot be recovered from it or treated as active analyses.
	missing := map[string]bool{}
	for _, a := range w.audit {
		_, active := w.analyses[a.Target]
		if a.Action == "analysis" && modules[a.Target].transient && !active && !missing[a.Target] {
			o.MissingTemporary = append(o.MissingTemporary, a.Target)
			missing[a.Target] = true
		}
	}
	o.Coverage = w.caseCoverage()
	if p.can(manage) {
		if o.Coverage != nil {
			_, o.Coverage.Recheck = s.recheckSource(w)
		}
		o.Delivery = auth.summary(w, p)
		o.Exercises = s.exercises(w)
	}
	if w.inbox.last.Revision != 0 {
		o.Last = &w.inbox.last
	}
	for id, r := range w.analyses {
		o.Analyses[id] = analysisWindow{At: r.at, KnownAt: r.knownAt, Scope: r.scope, Transient: modules[id].transient}
	}
	if r, ok := w.analyses["catalog"].report.(catalog.Report); ok {
		o.Assets = &r.Summary
		o.Sources = r.Sources
	}
	return w, o
}
