package caseimpact

import (
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
)

// CatalogView preserves first-party catalog facts when the workspace has
// no authority to project a separate ledger. Never follow a transitive
// "serves" edge or import unrelated agent activity on a different target.
func CatalogView(a Anchor, assets catalog.Report) View {
	v := View{CaseID: a.CaseID, CaseDigest: a.CaseDigest, Kind: a.Kind, AssetID: a.AssetID, OwnerRef: a.OwnerRef, DeploymentID: a.LocalDeployment,
		At: assets.At, KnownAt: assets.KnownAt, Artifact: a.Artifact, CaseAt: a.At, CaseKnownAt: a.KnownAt, ObservedAt: a.ObservedAt,
		Revision: a.Revision, Version: a.Version, State: "unconfirmed", Agents: []impact.Agent{}, Links: []impact.Link{}, Gaps: []impact.Gap{},
		Evidence: []string{a.AssetEvidence}}
	if a.ObservationRef != "" {
		v.Evidence = append(v.Evidence, a.ObservationRef)
	}
	if a.SourceRunRef != "" {
		v.Evidence = append(v.Evidence, a.SourceRunRef)
	}
	b, ok := binding(assets, a)
	if !ok || a.Conflict {
		v.gap("case_binding_unverified", "", "")
		return v
	}
	registered := make(map[string]string)
	for _, asset := range assets.Assets {
		if asset.Kind == "agent" {
			registered[asset.ID] = asset.Key
		}
	}
	byID := map[string]*impact.Agent{}
	for _, edge := range assets.Relations {
		if edge.To != a.AssetID || registered[edge.From] == "" || !b.Covers(edge.At, assets.KnownAt) {
			continue
		}
		configured := edge.Level == "potential" && edge.Kind == "can_use"
		called := edge.Level == "called" && edge.Kind == "calls"
		if !configured && !called {
			continue
		}
		agent := byID[edge.From]
		if agent == nil {
			agent = &impact.Agent{AgentID: edge.From, AgentKey: registered[edge.From]}
			byID[edge.From] = agent
		}
		agent.Configured = agent.Configured || configured
		if called {
			agent.Called++
		}
		agent.Evidence = append(agent.Evidence, edge.Evidence...)
	}
	for _, agent := range byID {
		agent.Evidence = unique(agent.Evidence)
		v.Agents = append(v.Agents, *agent)
		if agent.Configured {
			v.Summary.Configured++
		}
		if agent.Called != 0 {
			v.Summary.Observed++
		}
		v.Summary.Called += agent.Called
	}
	slices.SortFunc(v.Agents, func(a, b impact.Agent) int { return strings.Compare(a.AgentID, b.AgentID) })
	v.gap("case_mapping_missing", "", "")
	return v
}

func binding(assets catalog.Report, a Anchor) (catalog.Binding, bool) {
	if a.Scope != assets.Scope || a.At.After(assets.At) || a.KnownAt.After(assets.KnownAt) {
		return catalog.Binding{}, false
	}
	for _, b := range assets.Bindings {
		if b.Endpoint != a.Endpoint || b.AssetID != a.AssetID || b.Evidence != a.AssetEvidence ||
			b.RouteRef != a.RouteRef || b.DependencyID != a.DependencyID || b.AdvisoryID != a.AdvisoryID ||
			!b.Covers(a.At, assets.KnownAt) || !b.Covers(assets.At, assets.KnownAt) {
			continue
		}
		for _, src := range assets.Sources {
			if src.ID == b.SourceID && src.State == "reported" && src.Connector == a.Connector && src.Role == "posture" {
				return b, true
			}
		}
	}
	return catalog.Binding{}, false
}

func unique(in []string) []string {
	slices.Sort(in)
	return slices.Compact(in)
}

func (v *View) gap(reason, id, agent string) {
	next := catalog.Text{EN: "Request a current mapping and an independent route or runtime receipt for this exact call.",
		ZH: "补取当前受权映射，以及与该次调用精确匹配的独立路由或运行回执。"}
	switch reason {
	case "case_mapping_missing", "case_permit_inactive":
		next = catalog.Text{EN: "Ask the deployment owner for an active grant linking this case, binding and revision to the observed calls.",
			ZH: "请部署负责人提供有效批准，核对本案、绑定、修订和实际调用之间的对应关系。"}
	case "case_binding_unverified", "case_selection_changed", "case_revision_mismatch":
		next = catalog.Text{EN: "Reconcile the current binding and observed revision with the inventory owner. Check the effective interval again.",
			ZH: "请资产负责人核对当前绑定与实际修订，重新确认生效时段。"}
	case "case_witness_conflict", "case_authority_conflict":
		next = catalog.Text{EN: "Ask the independent source owners to reconcile the conflicting records before linking a result.",
			ZH: "请独立来源负责人核清冲突记录，再关联实际结果。"}
	case "case_mapping_stale":
		next = catalog.Text{EN: "Repeat the comparison against the current reports and both cutoffs.",
			ZH: "请按当前报告及生效、获知两个截止时点重新核对。"}
	}
	if len(v.Gaps) == 0 {
		v.Next = next
	}
	v.Gaps = append(v.Gaps, impact.Gap{AgentID: agent, MappingID: id, Reason: reason, Action: next, Evidence: []string{}})
	v.Summary.Pending = len(v.Gaps)
}

func (v *View) attach(link impact.Link, refs ...string) {
	link.Evidence = unique(append(slices.Clone(link.Evidence), refs...))
	v.Links = append(v.Links, link)
	v.Summary.Linked++
	for i := range v.Agents {
		a := &v.Agents[i]
		if a.AgentID != link.AgentID {
			continue
		}
		a.Linked++
		if link.Effect == "completed" {
			a.Effects++
			v.Summary.Effects++
		}
		if link.Transfer == "delivered" {
			a.Delivered++
			v.Summary.Delivered++
		}
		return
	}
}
