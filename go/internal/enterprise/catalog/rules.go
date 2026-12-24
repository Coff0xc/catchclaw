package catalog

import (
	"slices"
	"strconv"
)

const (
	expected = "expected"
	risk     = "confirmed_risk"
	pending  = "needs_evidence"
)

// Applicability is entirely data-driven. Covered counts assets with evidence
// for every applicable check. A confirmed finding survives unrelated gaps.
func (p *projection) assess() {
	byKind := map[string][]*Rule{}
	applied := map[string]bool{}
	for i := range p.report.Rules {
		r := &p.report.Rules[i]
		slices.Sort(r.Kinds)
		slices.Sort(r.Values)
		for _, kind := range r.Kinds {
			byKind[kind] = append(byKind[kind], r)
		}
	}
	for _, a := range p.assets {
		rules := byKind[a.Kind]
		if len(rules) == 0 {
			a.Decision = pending
			p.gap(a.ID, "no_applicable_control")
			continue
		}
		covered := true
		a.Decision = expected
		for _, r := range rules {
			applied[r.ID] = true
			f := p.feeds[r.SourceID]
			f.registered[a.ID] = true
			item := p.evaluateRule(a, r, f)
			switch item.Decision {
			case risk:
				p.report.Summary.Risks++
				a.Decision = risk
			case pending:
				p.report.Summary.Pending++
				covered = false
				f.pending[a.ID] = true
				if a.Decision != risk {
					a.Decision = pending
				}
			}
			p.report.Findings = append(p.report.Findings, item)
		}
		if covered {
			p.report.Summary.Covered++
		}
	}
	for _, r := range p.report.Rules {
		if !applied[r.ID] {
			p.gap(r.ID, "no_registered_assets")
		}
	}
}

func (p *projection) evaluateRule(a *Asset, r *Rule, f *feed) Finding {
	item := Finding{ID: stableID(p.report.Scope, "check", a.ID, r.ID), AssetID: a.ID, RuleID: r.ID, Revision: r.Revision,
		Title: r.Title, Severity: r.Severity, Evidence: []string{}}
	if f.status.BatchID != "" {
		item.Evidence = append(item.Evidence, f.status.BatchID)
	}
	switch {
	case f.status.State != "reported":
		item.Decision, item.Reason = pending, "source_"+f.status.State
	case f.source.Role == "posture":
		item.Decision, item.Reason = p.attributeCheck(&item, r, f)
	default:
		item.Decision, item.Reason = p.relationCheck(&item, r, f)
	}
	item.Evidence = distinct(item.Evidence)
	switch item.Decision {
	case risk:
		item.Action = r.Action
	case pending:
		item.Action = Text{
			EN: "Ask the source owner to confirm the binding and provide current evidence before deciding.",
			ZH: "请来源负责人核实绑定并补充当前证据，再作判断。",
		}
		if item.Reason == "source_unauthorized" {
			item.Action = Text{EN: "Keep this source paused until its owner renews the authorization.", ZH: "保持来源暂停，等待责任人续授权。"}
		}
	case expected:
		item.Action = Text{EN: "Keep monitoring this control on the next refresh.", ZH: "下次更新时继续核对本项控制。"}
	}
	return item
}

func (p *projection) attributeCheck(item *Finding, r *Rule, f *feed) (string, string) {
	id := item.AssetID
	if f.unresolved[id] {
		return pending, "ambiguous_observation"
	}
	fact := f.facts[id]
	if fact == nil {
		return pending, "missing_observation"
	}
	mapping := p.active[Endpoint{f.source.ID, fact.ExternalRef, fact.BindingID}]
	item.Evidence = append(item.Evidence, fact.Evidence, mapping.Evidence)
	v := fact.Attributes[r.Field]
	item.Observed = v
	if v == "" || v == "unknown" {
		return pending, "missing_attribute"
	}
	switch r.Operator {
	case "one_of":
		if !slices.Contains(r.Values, v) {
			return risk, "outside_allowed_values"
		}
	case "none_of":
		if slices.Contains(r.Values, v) {
			return risk, "forbidden_value"
		}
	case "at_most":
		value, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return pending, "invalid_number"
		}
		limit, _ := strconv.ParseUint(r.Values[0], 10, 64) // checked on input
		if value > limit {
			return risk, "threshold_exceeded"
		}
	default:
		return pending, "unsupported_operator"
	}
	return expected, "attribute_verified"
}

func (p *projection) relationCheck(item *Finding, r *Rule, f *feed) (string, string) {
	id := item.AssetID
	for _, target := range r.Values {
		edge, ok := f.witnesses[relationKey{id, r.Field, target}]
		if !ok {
			continue
		}
		// One witness suffices and bounds evidence fanout. The report retains
		// all relations for a reviewer who wants the other matching records.
		item.Evidence = append(item.Evidence, edge.Evidence...)
		item.Observed = edge.To
		if r.Operator == "forbids_relation" {
			return risk, "forbidden_relation"
		}
		return expected, "required_relation_observed"
	}
	if !f.observed[id] || f.unresolved[id] || f.unknownActor {
		return pending, "relation_coverage_unknown"
	}
	if r.Operator == "requires_relation" {
		return risk, "required_relation_missing"
	}
	return expected, "no_forbidden_relation_in_snapshot"
}
