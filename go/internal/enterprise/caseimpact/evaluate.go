package caseimpact

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
)

type eventKey struct{ caseID, callID string }

type projection struct {
	in                               Input
	assets                           catalog.Report
	native                           impact.Report
	authorities, sources, connectors map[string]bool
	conflicts                        map[string]bool
	approvals                        map[string]Approval
	witnesses                        map[eventKey]Witness
	changes                          map[string]impact.Change
	ambiguous                        map[eventKey]bool
}

// Evaluate retains the original impact result separately. Each case may
// show only the subset of those links proven against its own current facts.
func Evaluate(raw []byte, assets catalog.Report, events delegation.Report, anchors []Anchor) (Report, impact.Report, error) {
	in, err := decode(raw, assets)
	if err != nil {
		return Report{}, impact.Report{}, err
	}
	mapping, err := json.Marshal(in.Mapping)
	if err != nil {
		return Report{}, impact.Report{}, errors.New("invalid nested impact mapping")
	}
	native, err := impact.Evaluate(mapping, assets, events)
	if err != nil {
		return Report{}, impact.Report{}, err
	}
	if len(anchors) > MaxCases {
		return Report{}, impact.Report{}, errors.New("too many case anchors")
	}
	p := projection{in: in, assets: assets, native: native}
	p.authority(events)
	p.index(events, anchors)
	out := Report{Schema: ReportSchema, Scope: assets.Scope, At: assets.At, KnownAt: assets.KnownAt, Cases: []View{}}
	seen := map[string]bool{}
	for _, a := range anchors {
		if a.Scope != assets.Scope || a.CaseID == "" || seen[a.CaseID] || a.At.After(in.At) || a.KnownAt.After(in.KnownAt) {
			return Report{}, impact.Report{}, errors.New("ambiguous or out-of-scope case anchor")
		}
		seen[a.CaseID] = true
		out.Cases = append(out.Cases, p.review(a))
	}
	slices.SortFunc(out.Cases, func(a, b View) int { return strings.Compare(a.CaseID, b.CaseID) })
	return out, native, nil
}

func (p *projection) index(events delegation.Report, anchors []Anchor) {
	p.conflicts = map[string]bool{}
	p.approvals = map[string]Approval{}
	p.witnesses = map[eventKey]Witness{}
	p.changes = map[string]impact.Change{}
	p.ambiguous = map[eventKey]bool{}
	reserved := map[string]bool{lower(p.in.Mapping.Permit.EvidenceRef): true}
	for _, a := range anchors {
		for _, ref := range a.References {
			reserved[lower(ref)] = true
		}
		for _, ref := range []string{a.ObservationRef, a.SourceRunRef, a.AssetEvidence, a.CaseDigest} {
			reserved[lower(ref)] = true
		}
	}
	for _, e := range events.Evidence {
		reserved[lower(e.EvidenceRef)] = true
	}
	for _, asset := range p.assets.Assets {
		for _, ref := range asset.Evidence {
			reserved[lower(ref)] = true
		}
	}
	for _, r := range p.assets.Relations {
		for _, ref := range r.Evidence {
			reserved[lower(ref)] = true
		}
	}
	for _, b := range p.assets.Bindings {
		reserved[lower(b.Evidence)] = true
	}
	for _, c := range p.in.Mapping.Mappings {
		if c.KnownAt.After(p.in.KnownAt) {
			continue
		}
		reserved[lower(c.EvidenceRef)] = true
		if c.Revision > p.changes[c.ID].Revision {
			p.changes[c.ID] = c
		}
	}
	// Only identical redelivery is idempotent. One proof cannot attest
	// two operations, or serve as both a grant and its own witness.
	reserve := func(ref string) {
		key := lower(ref)
		if reserved[key] {
			p.conflicts[key] = true
		}
		reserved[key] = true
	}
	for _, a := range p.in.Approvals {
		if a.KnownAt.After(p.in.KnownAt) {
			continue
		}
		if old, ok := p.approvals[a.CaseID]; ok {
			if old == a {
				continue
			}
			p.ambiguous[eventKey{a.CaseID, ""}] = true
		}
		p.approvals[a.CaseID] = a
		reserve(a.EvidenceRef)
	}
	for _, w := range p.in.Witnesses {
		if w.KnownAt.After(p.in.KnownAt) || w.At.After(p.in.At) {
			continue
		}
		key := eventKey{w.CaseID, w.CallID}
		if old, ok := p.witnesses[key]; ok {
			if old == w {
				continue
			}
			p.ambiguous[key] = true
		}
		p.witnesses[key] = w
		reserve(w.EvidenceRef)
	}
}

func (p *projection) witness(permit Approval, b catalog.Binding, l impact.Link) (Witness, string) {
	key := eventKey{permit.CaseID, l.CallID}
	w, ok := p.witnesses[key]
	if !ok {
		return Witness{}, "case_witness_missing"
	}
	if p.ambiguous[key] || p.conflicts[lower(w.EvidenceRef)] {
		return Witness{}, "case_witness_conflict"
	}
	if w.PermitRef != permit.EvidenceRef || w.SourceID != permit.Attestor.SourceID || w.Connector != permit.Attestor.Connector ||
		w.AuthorityRef != permit.Attestor.Authority {
		return Witness{}, "case_authority_conflict"
	}
	if w.Backend != permit.Backend || w.DeploymentID != l.DeploymentID || w.DeploymentKey != l.DeploymentKey ||
		w.LocalDeployment != permit.LocalDeployment || w.BindingID != permit.Endpoint.BindingID || w.RouteRef != permit.RouteRef ||
		w.DependencyID != permit.DependencyID || w.Revision != permit.Revision || w.Version != permit.Version {
		return Witness{}, "case_revision_mismatch"
	}
	m := p.changes[l.MappingID]
	if m.Claim == nil || w.MappingID != l.MappingID || w.MappingRevision != l.Revision || m.Revision != l.Revision ||
		w.TaskID != l.TaskID || w.OperationID != l.OperationID || w.GrantID != m.Claim.GrantID ||
		w.AgentID != l.AgentID || w.Tool != l.Tool || w.Target != l.Target || w.RuntimeRef != m.Claim.RuntimeRef ||
		!slices.Contains(l.Evidence, w.RuntimeRef) {
		return Witness{}, "case_call_mismatch"
	}
	if !w.At.Equal(l.At) || w.KnownAt.After(m.KnownAt) || permit.KnownAt.After(w.At) ||
		!permit.Covers(w.At, p.in.KnownAt) || !b.Covers(w.At, p.in.KnownAt) {
		return Witness{}, "case_witness_time"
	}
	return w, ""
}

func (p *projection) review(a Anchor) View {
	v := CatalogView(a, p.assets)
	b, ok := binding(p.assets, a)
	if !ok || a.Conflict {
		return v
	}
	permit, ok := p.approvals[a.CaseID]
	if !ok {
		return v
	}
	v.Gaps = []impact.Gap{}
	v.Summary.Pending = 0
	if p.ambiguous[eventKey{a.CaseID, ""}] {
		v.gap("case_witness_conflict", "", "")
		return v
	}
	if reason := p.approved(a, permit, b); reason != "" {
		v.gap(reason, "", "")
		return v
	}
	// A backend may serve many routes. A call on another route cannot
	// appear here without its own matching routing receipt.
	for _, l := range p.native.Links {
		w, reason := p.witness(permit, b, l)
		if reason != "" {
			v.gap(reason, "", "")
			continue
		}
		if len(v.Links) == 0 {
			v.DeploymentID = p.native.DeploymentID
			v.Evidence = unique(append(v.Evidence, permit.EvidenceRef, permit.MappingRef))
			if a.Kind == "ingress" {
				v.Agents = []impact.Agent{}
				v.Summary.Configured, v.Summary.Observed, v.Summary.Called = 0, 0, 0
				for _, agent := range p.native.Agents {
					if !agent.Configured {
						continue
					}
					v.Agents = append(v.Agents, impact.Agent{AgentID: agent.AgentID, AgentKey: agent.AgentKey, Configured: true, Evidence: []string{}})
					v.Summary.Configured++
				}
			}
		}
		if a.Kind == "ingress" {
			i := slices.IndexFunc(v.Agents, func(agent impact.Agent) bool { return agent.AgentID == l.AgentID })
			if i < 0 {
				i = len(v.Agents)
				v.Agents = append(v.Agents, impact.Agent{AgentID: l.AgentID, AgentKey: l.AgentKey, Evidence: []string{}})
			}
			if v.Agents[i].Called == 0 {
				v.Summary.Observed++
			}
			v.Agents[i].Called++
			v.Agents[i].Evidence = append(v.Agents[i].Evidence, w.EvidenceRef)
			v.Summary.Called++
		}
		v.attach(l, a.ObservationRef, a.SourceRunRef, a.AssetEvidence, permit.EvidenceRef, w.EvidenceRef)
	}
	// Preserve relevant missing-receipt diagnostics. The original impact
	// report retains the full cross-deployment and unlinked call history.
	for _, gap := range p.native.Gaps {
		if len(v.Links) > 0 && gap.MappingID != "" && !slices.ContainsFunc(v.Links, func(l impact.Link) bool { return l.MappingID == gap.MappingID }) {
			continue
		}
		gap.Evidence = []string{}
		if len(v.Links) == 0 {
			gap.MappingID, gap.AgentID = "", ""
		}
		v.Gaps = append(v.Gaps, gap)
	}
	if len(v.Links) == 0 && len(v.Gaps) == 0 {
		v.gap("case_mapping_missing", "", "")
	}
	v.Summary.Pending = len(v.Gaps)
	if len(v.Gaps) > 0 {
		v.Next = v.Gaps[0].Action
		if len(v.Links) > 0 {
			v.State = "partial"
		}
	} else {
		v.State = "linked"
		v.Next = catalog.Text{EN: "Review each independent receipt with the owner. Shared use alone does not establish causation or loss.",
			ZH: "请与责任人逐一核对独立回执。仅凭共同使用无法认定事故原因或业务损失。"}
	}
	return v
}
