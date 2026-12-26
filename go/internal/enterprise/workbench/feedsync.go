package workbench

import (
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/feedsync"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Only show a one-way cursor reference to the reader. A resume cursor
// belongs to the independent receiver and must never be copied out here.
type feedView struct {
	catalog.Scope
	Connector string           `json:"connector"`
	At        time.Time        `json:"at"`
	KnownAt   time.Time        `json:"known_at"`
	State     string           `json:"state"`
	ReadOnly  bool             `json:"read_only"`
	Summary   feedsync.Summary `json:"summary"`
	Sources   []feedSource     `json:"sources"`
	Routes    []feedsync.Route `json:"routes"`
	Leads     []feedLead       `json:"leads"`
	Gaps      []feedsync.Gap   `json:"gaps"`

	// Session-only matching facts. Keep the CLI and published feed unchanged.
	effective map[ingest.IngressBinding]string
}

type feedSource struct {
	Role         string    `json:"role"`
	SourceID     string    `json:"source_id"`
	State        string    `json:"state"`
	CursorRef    string    `json:"cursor_ref,omitempty"`
	FactsDigest  string    `json:"facts_digest,omitempty"`
	StartedAt    time.Time `json:"started_at,omitzero"`
	EndedAt      time.Time `json:"ended_at,omitzero"`
	KnownAt      time.Time `json:"known_at,omitzero"`
	Usable       int       `json:"usable"`
	Stale        int       `json:"stale"`
	Outstanding  int       `json:"outstanding"`
	PendingPages int       `json:"pending_pages"`
	authority    string
}

type feedLead struct {
	Endpoint   string    `json:"endpoint_id"`
	Binding    string    `json:"binding_id"`
	Owner      string    `json:"owner"`
	ObservedAt time.Time `json:"observed_at"`
	route      string
}

func feedModule() module {
	return module{sample: feedsync.Sample, scenario: feedsync.Scenario, transient: true,
		evaluate: func(raw []byte, w snapshot) (analysis, error) {
			r, err := reviewFeeds(raw)
			if err != nil {
				return analysis{}, err
			}
			// The public revision intentionally omits authority names. Don't let
			// an identical export silently reuse another provider's projection.
			if old, ok := w.analyses["feedsync"].report.(feedView); ok {
				for _, src := range r.Sources {
					for _, prev := range old.Sources {
						if src.State == "current" && prev.State == "current" && src.SourceID == prev.SourceID &&
							src.FactsDigest == prev.FactsDigest && src.authority != prev.authority {
							return analysis{}, errors.New("same source export declared by a different authority")
						}
					}
				}
			}
			return analysis{scope: boundary(r.Scope), at: r.At, knownAt: r.KnownAt, report: r}, nil
		}}
}

func reviewFeeds(raw []byte) (feedView, error) {
	r, err := feedsync.Evaluate(raw)
	if err != nil {
		return feedView{}, err
	}
	out := feedView{Scope: r.Scope, Connector: r.Connector, At: r.At, KnownAt: r.KnownAt, ReadOnly: r.ReadOnly,
		State: r.State, Summary: r.Summary, Routes: r.Routes, Gaps: r.Gaps, Leads: []feedLead{}, effective: map[ingest.IngressBinding]string{}}
	for _, f := range r.Perimeter.Findings {
		if f.Asset != nil && f.Gateway != nil {
			out.effective[f.Asset.IngressBinding] = f.Gateway.EffectiveRevision
		}
	}
	for _, s := range r.Sources {
		src := feedSource{Role: s.Role, SourceID: s.SourceID, authority: s.AuthorityRef, State: s.State, FactsDigest: s.FactsDigest, StartedAt: s.StartedAt,
			EndedAt: s.EndedAt, KnownAt: s.KnownAt, Usable: s.Usable, Stale: s.Stale, Outstanding: s.Outstanding, PendingPages: s.PendingPages}
		if s.Cursor != "" {
			ref, err := evidence.HashValue([]string{r.Scope.TenantID, r.Scope.Region, r.Scope.Environment, r.Connector, s.SourceID, s.Cursor})
			if err != nil {
				return feedView{}, err
			}
			src.CursorRef = ref
		}
		out.Sources = append(out.Sources, src)
	}
	for _, lead := range r.Leads {
		out.Leads = append(out.Leads, feedLead{lead.EndpointID, lead.BindingID, lead.Owner, lead.ObservedAt, lead.RouteRef})
	}
	return out, nil
}

// Analysis rows cannot create, update or close cases even when a route name
// matches an active dispatch. The assignee is a suggested evidence owner.
func feedSignals(r feedView, emit func(triageRow)) {
	for _, v := range r.Routes {
		if v.Decision == "expected" {
			continue
		}
		row := triageRow{Subject: v.EndpointID, Context: v.BindingID, Decision: v.Decision, Reason: v.Reason,
			Group: signalGroup(v.Decision), Owner: v.Owner}
		if v.Assignee != v.Owner {
			row.Label = &catalog.Text{EN: "Request evidence from " + v.Assignee, ZH: "建议向 " + v.Assignee + " 补证"}
		}
		emit(row)
	}
	for _, v := range r.Leads {
		emit(triageRow{Group: "incomplete", Subject: v.Endpoint, Context: v.Binding, Owner: v.Owner, Decision: "needs_evidence",
			Reason: "unclaimed", Label: &catalog.Text{EN: "Confirm ownership of an external lead", ZH: "核实外部线索归属"}})
	}
}
