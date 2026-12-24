package catalog

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Evaluate is a deterministic, side-effect-free replay. Scope declarations
// here apply only to the synthetic exercise. They grant no access to a tenant.
func Evaluate(raw []byte) (Report, error) {
	in, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	sources, err := in.validate()
	if err != nil {
		return Report{}, err
	}
	p := newProjection(in, sources)
	if err := p.selectBatches(in.Batches); err != nil {
		return Report{}, err
	}
	p.mapBindings(in.Bindings)
	p.readFacts()
	p.readLinks()
	p.assess()
	return p.finish(), nil
}

type gapKey struct{ subject, reason string }
type relationKey struct{ actor, kind, targetKind string }

type projection struct {
	report   Report
	assets   map[string]*Asset
	feeds    map[string]*feed
	active   map[Endpoint]Binding
	inactive map[Endpoint]string
	gaps     map[gapKey][]string
}

type feed struct {
	source     Source
	status     SourceStatus
	batch      *Batch
	contenders []string
	// A registered subject remains in the denominator when its source fails.
	registered   map[string]bool
	observed     map[string]bool
	unresolved   map[string]bool
	pending      map[string]bool
	unknownActor bool
	// Each projection holds at most one unambiguous observation per asset
	// from this feed, or a set of independently attributable relations.
	facts     map[string]*Fact
	witnesses map[relationKey]Relation
}

func stableID(scope Scope, parts ...string) string {
	// All ID parts are validated opaque references and exclude the separator.
	fields := []string{scope.TenantID, scope.Region, scope.Environment}
	return evidence.HashBytes([]byte(strings.Join(append(fields, parts...), "/")))
}

func newProjection(in Input, sources map[string]Source) *projection {
	p := &projection{
		report: Report{
			Schema: ReportSchema, Mode: in.Mode, Scope: in.Scope, At: in.At.UTC(), KnownAt: in.KnownAt.UTC(),
			Summary: Summary{Registered: len(in.Assets)}, Kinds: in.Kinds, Rules: in.Rules,
			Assets: make([]Asset, len(in.Assets)), Bindings: []Binding{}, Relations: []Relation{}, Findings: []Finding{}, Gaps: []Gap{},
		},
		assets: make(map[string]*Asset), feeds: make(map[string]*feed), active: make(map[Endpoint]Binding), inactive: make(map[Endpoint]string), gaps: make(map[gapKey][]string),
	}
	for i, r := range in.Assets {
		a := &p.report.Assets[i]
		*a = Asset{Registration: r, Key: stableID(in.Scope, "asset", r.ID), Connectors: []string{}, Attributes: map[string]string{}, Evidence: []string{}}
		p.assets[r.ID] = a
		if r.Owner == "" {
			p.gap(r.ID, "unassigned_owner")
		}
	}
	for _, s := range sources {
		f := &feed{source: s, status: SourceStatus{ID: s.ID, Connector: s.Connector, Authority: s.Authority, Role: s.Role, State: "not_observed"},
			registered: map[string]bool{}, observed: map[string]bool{}, unresolved: map[string]bool{}, pending: map[string]bool{}, facts: map[string]*Fact{}, witnesses: map[relationKey]Relation{}}
		if !s.Covers(in.At, in.KnownAt) {
			f.status.State = "unauthorized"
		}
		p.feeds[s.ID] = f
	}
	return p
}

func (p *projection) gap(subject, reason string, refs ...string) {
	key := gapKey{subject, reason}
	if _, ok := p.gaps[key]; !ok {
		if reason == "unclaimed" {
			p.report.Summary.Unclaimed++
		}
		if strings.HasSuffix(reason, "_conflict") {
			p.report.Summary.Conflicts++
		}
		p.gaps[key] = []string{}
	}
	p.gaps[key] = append(p.gaps[key], refs...)
}

func distinct(values []string) []string {
	slices.Sort(values)
	return slices.Compact(values)
}

// Later knowledge can correct the same effective snapshot. Neither an older
// late delivery nor an older complete snapshot can mask a newer gap.
func (p *projection) selectBatches(batches []Batch) error {
	seen := map[[2]string]*Batch{}
	for i := range batches {
		b := &batches[i]
		f := p.feeds[b.SourceID]
		if !f.source.Covers(p.report.At, p.report.KnownAt) || b.At.After(p.report.At) || b.KnownAt.After(p.report.KnownAt) {
			continue
		}
		key := [2]string{b.SourceID, b.ID}
		if previous := seen[key]; previous != nil {
			left, lerr := evidence.HashValue(previous)
			right, rerr := evidence.HashValue(b)
			if lerr != nil || rerr != nil || left != right {
				return fmt.Errorf("source batch identity reused for different evidence")
			}
			continue
		}
		seen[key] = b
		if f.batch != nil {
			order := cmp.Or(b.At.Compare(f.batch.At), b.KnownAt.Compare(f.batch.KnownAt))
			if order < 0 {
				continue
			}
			if order == 0 {
				f.status.State = "conflict"
				f.status.BatchID = ""
				f.contenders = append(f.contenders, b.ID)
				continue
			}
		}
		f.batch = b
		f.contenders = []string{b.ID}
		f.status.At, f.status.KnownAt, f.status.BatchID = b.At.UTC(), b.KnownAt.UTC(), b.ID
		switch {
		case !f.source.Covers(b.At, p.report.KnownAt):
			f.status.State = "unauthorized"
		case !b.Complete:
			f.status.State = "incomplete"
		case p.report.At.Sub(b.At) > time.Duration(f.source.MaxAgeSeconds)*time.Second:
			f.status.State = "stale"
		default:
			f.status.State = "reported"
		}
	}
	for _, f := range p.feeds {
		if f.status.State != "reported" {
			p.gap(f.source.ID, "source_"+f.status.State, f.contenders...)
		}
	}
	return nil
}

func (p *projection) readFacts() {
	for _, f := range p.feeds {
		if f.status.State != "reported" || f.source.Role != "posture" {
			continue
		}
		for i := range f.batch.Facts {
			row := &f.batch.Facts[i]
			b, ok := p.resolve(Endpoint{f.source.ID, row.ExternalRef, row.BindingID}, f.batch.At, row.Evidence)
			if !ok {
				continue
			}
			id := b.AssetID
			if prev := f.facts[id]; prev != nil {
				f.unresolved[id] = true
				p.gap(f.source.ID+"/"+id, "fact_conflict", prev.Evidence, row.Evidence)
				continue
			}
			f.facts[id] = row
		}
		for id, row := range f.facts {
			if f.unresolved[id] {
				continue
			}
			f.observed[id] = true
			a := p.assets[id]
			a.Evidence = append(a.Evidence, row.Evidence)
			for k, v := range row.Attributes {
				a.Attributes[f.source.ID+"/"+k] = v
			}
		}
	}
}

func (p *projection) finish() Report {
	r := &p.report
	for k, refs := range p.gaps {
		r.Gaps = append(r.Gaps, Gap{Subject: k.subject, Reason: k.reason, Evidence: distinct(refs)})
	}
	for _, f := range p.feeds {
		f.status.Registered = len(f.registered)
		for id := range f.registered {
			if f.observed[id] && !f.unresolved[id] && !f.pending[id] && !f.unknownActor {
				f.status.Covered++
			}
		}
		r.Sources = append(r.Sources, f.status)
	}
	for i := range r.Assets {
		a := &r.Assets[i]
		a.Connectors = distinct(a.Connectors)
		a.Evidence = distinct(a.Evidence)
	}
	slices.SortFunc(r.Kinds, func(a, b Kind) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(r.Assets, func(a, b Asset) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(r.Sources, func(a, b SourceStatus) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(r.Bindings, func(a, b Binding) int {
		return cmp.Or(cmp.Compare(a.SourceID, b.SourceID), cmp.Compare(a.ExternalRef, b.ExternalRef), cmp.Compare(a.BindingID, b.BindingID))
	})
	slices.SortFunc(r.Rules, func(a, b Rule) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(r.Relations, func(a, b Relation) int { return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.ID, b.ID)) })
	slices.SortFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.AssetID, b.AssetID), cmp.Compare(a.RuleID, b.RuleID))
	})
	slices.SortFunc(r.Gaps, func(a, b Gap) int { return cmp.Or(cmp.Compare(a.Subject, b.Subject), cmp.Compare(a.Reason, b.Reason)) })
	return *r
}
