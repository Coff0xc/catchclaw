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
	ExceptionCount int                       `json:"exception_count,omitempty"`
	Notices        []notice                  `json:"notices"`
	Last           *updateStamp              `json:"last,omitempty"`
	Checks         *checkView                `json:"checks,omitempty"`
	Analyses       map[string]analysisWindow `json:"analyses"`
	Assets         *catalog.Summary          `json:"assets,omitempty"`
	Sources        []catalog.SourceStatus    `json:"sources,omitempty"`
}

// Return the case list and the corresponding check round from one committed
// snapshot, even when a scheduler tick publishes during a page load.
func (s *session) overviewSnapshot(include bool, p principal) (snapshot, *overview) {
	if !include {
		return s.read(), nil
	}
	s.mu.RLock()
	w := s.current
	var checks *checkView
	if s.checks != nil {
		v := s.checkViewLocked()
		checks = &v
	}
	s.mu.RUnlock()
	o := &overview{ExceptionCount: len(w.exceptions), Notices: w.notices(p), Checks: checks, Analyses: map[string]analysisWindow{}}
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
