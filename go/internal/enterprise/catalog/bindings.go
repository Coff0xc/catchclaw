package catalog

import (
	"strings"
	"time"
)

func (e Endpoint) subject() string {
	return strings.Join([]string{e.SourceID, e.ExternalRef, e.BindingID}, "/")
}

// Only currently valid grants can resolve a link. A historical observation
// also has to fall inside the very same incarnation's authorization window.
func (p *projection) resolve(e Endpoint, at time.Time, ref string) (Binding, bool) {
	b, ok := p.active[e]
	if ok && b.Covers(at, p.report.KnownAt) {
		return b, true
	}
	reason := p.inactive[e]
	switch {
	case ok:
		reason = "outside_binding_window"
	case p.feeds[e.SourceID].status.State == "unauthorized":
		reason = "source_unauthorized"
	case reason == "":
		reason = "unclaimed"
	}
	p.gap(e.subject(), reason, ref)
	return Binding{}, false
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

type assignment struct {
	Binding
	originalEnd, withdrawalKnown time.Time
}

// Intersect the binding with its parent grant. Keep withdrawn assignments
// internally so a newly resolved ambiguity cannot validate an earlier case.
func intersect(b Binding, grant Window, known time.Time) assignment {
	b.ValidFrom = later(b.ValidFrom, grant.ValidFrom)
	b.ValidUntil = earlier(b.ValidUntil, grant.ValidUntil)
	b.KnownAt = later(b.KnownAt, grant.KnownAt)
	end := b.ValidUntil
	var withdrawalKnown time.Time
	for _, w := range []Window{b.Window, grant} {
		if !w.RevokedAt.IsZero() && !w.RevocationKnownAt.After(known) && w.RevokedAt.Before(end) {
			b.ValidUntil = earlier(b.ValidUntil, w.RevokedAt)
			withdrawalKnown = later(withdrawalKnown, w.RevocationKnownAt)
		}
	}
	b.RevokedAt, b.RevocationKnownAt = time.Time{}, time.Time{}
	return assignment{b, end, withdrawalKnown}
}

func (p *projection) mapBindings(bindings []Binding) {
	// One upstream connector-local incarnation may have only one active
	// assignment, even if two feeds claim it under different source IDs.
	namespaces := map[[3]string][]assignment{}
	at, known := p.report.At, p.report.KnownAt
	for _, b := range bindings {
		f := p.feeds[b.SourceID]
		if b.KnownAt.After(known) || f.source.KnownAt.After(known) {
			continue
		}
		if b.Covers(at, known) {
			f.registered[b.AssetID] = true
		}
		p.inactive[b.Endpoint] = "inactive_binding"
		ns := [3]string{f.source.Connector, b.ExternalRef, b.BindingID}
		namespaces[ns] = append(namespaces[ns], intersect(b, f.source.Window, known))
	}
	for _, history := range namespaces {
		b, ok := p.selectBinding(history)
		if !ok || p.feeds[b.SourceID].status.State == "unauthorized" {
			continue
		}
		p.active[b.Endpoint] = b
		p.report.Bindings = append(p.report.Bindings, b)
		a := p.assets[b.AssetID]
		a.Connectors = append(a.Connectors, p.feeds[b.SourceID].source.Connector)
		a.Evidence = append(a.Evidence, b.Evidence)
	}
}

func (p *projection) rejectBinding(b Binding) {
	p.inactive[b.Endpoint] = "binding_conflict"
	p.feeds[b.SourceID].unresolved[b.AssetID] = true
	p.gap(b.subject(), "binding_conflict", b.Evidence)
}

func (p *projection) selectBinding(history []assignment) (Binding, bool) {
	var active []Binding
	at := p.report.At
	for _, b := range history {
		if b.Covers(at, p.report.KnownAt) {
			active = append(active, b.Binding)
		}
	}
	if len(active) == 0 {
		return Binding{}, false
	}
	if len(active) > 1 {
		for _, b := range active {
			p.rejectBinding(b)
		}
		return Binding{}, false
	}
	// Clip the usable interval to exclude older ambiguous assignments,
	// even if only one of them is still active at the report cutoff.
	chosen := active[0]
	start := chosen.ValidFrom
	for _, b := range history {
		if !b.ValidFrom.Before(b.originalEnd) {
			continue
		}
		if !b.ValidUntil.After(at) && b.originalEnd.After(start) {
			chosen.KnownAt = later(chosen.KnownAt, b.withdrawalKnown)
		}
		if !b.ValidFrom.Before(b.ValidUntil) {
			continue
		}
		if !b.ValidUntil.After(at) && b.ValidUntil.After(chosen.ValidFrom) {
			chosen.ValidFrom = b.ValidUntil
		}
		if b.ValidFrom.After(at) && b.ValidFrom.Before(chosen.ValidUntil) {
			chosen.ValidUntil = b.ValidFrom
		}
	}
	chosen.ValidFrom = chosen.ValidFrom.UTC()
	chosen.ValidUntil = chosen.ValidUntil.UTC()
	chosen.KnownAt = chosen.KnownAt.UTC()
	return chosen, true
}
