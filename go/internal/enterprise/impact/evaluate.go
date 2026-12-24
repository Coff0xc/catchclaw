package impact

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type review struct {
	report            Report
	permit            Permit
	assets            map[string]catalog.Asset
	agents            map[string]*Agent
	bindings          map[catalog.Endpoint]catalog.Binding
	bindingRefs       map[string]int
	inventoryBindings map[string]int
	sources           map[string]catalog.SourceStatus
	calls             map[string][]catalog.Relation
	findings          map[string]delegation.Finding
	collectors        map[string]delegation.Source
	citations         map[string][]delegation.Citation
}

// Evaluate requires the current in-memory outputs of catalog.Evaluate and
// delegation.Evaluate. It never mutates, merges or persists either report.
func Evaluate(raw []byte, assets catalog.Report, d delegation.Report) (Report, error) {
	in, err := decode(raw, assets, d)
	if err != nil {
		return Report{}, err
	}
	ca, err := evidence.HashValue(assets)
	if err != nil {
		return Report{}, err
	}
	da, err := evidence.HashValue(d)
	if err != nil {
		return Report{}, err
	}
	x := review{
		report: Report{Schema: ReportSchema, Mode: in.Mode, Scope: in.Scope, At: in.At.UTC(), KnownAt: in.KnownAt.UTC(),
			DeploymentID: in.Permit.DeploymentID, CatalogDigest: ca, DelegationDigest: da,
			Agents: []Agent{}, Links: []Link{}, Gaps: []Gap{}},
		permit: in.Permit, assets: map[string]catalog.Asset{}, agents: map[string]*Agent{},
		bindings: map[catalog.Endpoint]catalog.Binding{}, bindingRefs: map[string]int{}, sources: map[string]catalog.SourceStatus{},
		inventoryBindings: map[string]int{},
		calls:             map[string][]catalog.Relation{}, findings: map[string]delegation.Finding{}, collectors: map[string]delegation.Source{},
		citations: map[string][]delegation.Citation{},
	}
	if err := x.index(assets, d); err != nil {
		return Report{}, err
	}
	x.join(in)
	return x.finish(), nil
}

func (x *review) index(assets catalog.Report, d delegation.Report) error {
	for _, a := range assets.Assets {
		if _, used := x.assets[a.ID]; used || a.ID == "" || a.Key == "" {
			return fmt.Errorf("invalid or duplicate catalog identity")
		}
		x.assets[a.ID] = a
	}
	x.report.DeploymentKey = x.assets[x.permit.DeploymentID].Key
	for _, s := range assets.Sources {
		if _, used := x.sources[s.ID]; used {
			return fmt.Errorf("ambiguous catalog source")
		}
		x.sources[s.ID] = s
	}
	for _, b := range assets.Bindings {
		if _, used := x.bindings[b.Endpoint]; used {
			return fmt.Errorf("ambiguous catalog binding")
		}
		x.bindings[b.Endpoint] = b
		x.bindingRefs[b.Evidence]++
		if b.SourceID == x.permit.Inventory.SourceID {
			x.inventoryBindings[b.AssetID]++
		}
	}
	relations := map[string]bool{}
	for _, edge := range assets.Relations {
		if relations[edge.ID] || edge.ID == "" {
			return fmt.Errorf("ambiguous catalog relation")
		}
		relations[edge.ID] = true
		src := x.sources[edge.SourceID]
		if edge.To != x.permit.DeploymentID || x.report.DeploymentKey == "" || src.State != "reported" || src.Role != edge.Level ||
			x.assets[edge.From].Kind != "agent" || edge.At.After(assets.At) || edge.At.After(src.At) || src.KnownAt.After(assets.KnownAt) {
			continue
		}
		configured := edge.Level == "potential" && edge.Kind == "can_use"
		observed := edge.Level == "called" && edge.Kind == "calls"
		if !configured && !observed {
			continue
		}
		a := x.agents[edge.From]
		if a == nil {
			a = &Agent{AgentID: edge.From, AgentKey: x.assets[edge.From].Key, Evidence: []string{}}
			x.agents[edge.From] = a
		}
		a.Evidence = append(a.Evidence, edge.Evidence...)
		if configured {
			a.Configured = true
		}
		if observed {
			a.Called++
			x.calls[edge.OperationRef] = append(x.calls[edge.OperationRef], edge)
		}
	}
	for _, s := range d.Sources {
		if _, used := x.collectors[s.SourceID]; used || s.Scope != d.Scope {
			return fmt.Errorf("out-of-scope or duplicate delegation source")
		}
		x.collectors[s.SourceID] = s
	}
	for _, f := range d.Findings {
		if _, used := x.findings[f.CallID]; used || f.CallID == "" || f.ID == "" {
			return fmt.Errorf("ambiguous delegation finding")
		}
		x.findings[f.CallID] = f
	}
	for _, c := range d.Evidence {
		x.citations[c.EvidenceRef] = append(x.citations[c.EvidenceRef], c)
	}
	return nil
}

func (x *review) join(in Input) {
	if !x.permit.Covers(in.At, in.KnownAt) {
		x.gap("", "", "permit_inactive")
		return
	}
	if !x.source(x.permit.Inventory, "posture") || !x.source(x.permit.Runtime, "called") {
		x.gap("", "", "catalog_source_changed", x.permit.EvidenceRef)
		return
	}
	if !x.permit.independent() || !independent(in.Connector, x.permit.Inventory.Connector, x.permit.Runtime.Connector) {
		x.gap("", "", "authority_conflict", x.permit.EvidenceRef)
		return
	}
	deployment := x.bindings[x.permit.Deployment]
	if !x.identified(deployment, x.permit.DeploymentID) {
		x.gap("", "", "deployment_unverified", x.permit.EvidenceRef)
		return
	}
	changes, conflicts := in.revisions()
	touched := map[string]bool{}
	withdrawn := map[string]bool{}
	for _, c := range changes {
		switch {
		case conflicts[c.ID]:
			x.gap(c.ID, "", "mapping_conflict")
		case c.Action == "unbind":
			withdrawn[c.ID] = true
			x.gap(c.ID, "", "mapping_withdrawn", c.EvidenceRef)
		default:
			m := c.Claim
			touched[m.OperationID] = true
			link, issue := x.match(c, deployment)
			if issue != "" {
				x.gap(c.ID, m.AgentID, issue, c.EvidenceRef)
				continue
			}
			x.outcomes(c, &link)
			link.Evidence = unique(link.Evidence)
			x.report.Links = append(x.report.Links, link)
			a := x.agents[link.AgentID]
			a.Linked++
			if link.Effect == "completed" {
				a.Effects++
			}
			if link.Transfer == "delivered" {
				a.Delivered++
			}
		}
	}
	if len(changes) == 0 {
		x.gap("", "", "mapping_missing")
		return
	}
	// Avoid a second "unlinked" diagnostic for a known withdrawal.
	// The earlier claim can never produce a link or an outcome.
	for _, prior := range in.Mappings {
		if withdrawn[prior.ID] && prior.Claim != nil && !prior.KnownAt.After(in.KnownAt) {
			touched[prior.Claim.OperationID] = true
		}
	}
	for op, edges := range x.calls {
		if touched[op] {
			continue
		}
		for _, edge := range edges {
			x.gap("", edge.From, "runtime_call_unlinked", edge.ID)
		}
	}
}

// A posture observation belongs to a specific endpoint only when the
// inventory has a single binding for that registration in this projection.
func (x *review) identified(b catalog.Binding, id string) bool {
	a := x.assets[id]
	return b.AssetID == id && b.SourceID == x.permit.Inventory.SourceID && x.inventoryBindings[id] == 1 &&
		x.bindingRefs[b.Evidence] == 1 && b.Covers(x.report.At, x.report.KnownAt) && a.Owner != "" &&
		a.Attributes[b.SourceID+"/identity_verified"] == "yes"
}

func (x *review) source(want Source, role string) bool {
	s := x.sources[want.SourceID]
	return s.Role == role && s.State == "reported" && s.Connector == want.Connector && s.Authority == want.Authority &&
		refs(s.BatchID) && !s.At.IsZero() && !s.At.After(x.report.At) && !s.KnownAt.Before(s.At) && !s.KnownAt.After(x.report.KnownAt)
}

func unique(items []string) []string {
	slices.Sort(items)
	return slices.Compact(items)
}

func (x *review) finish() Report {
	r := &x.report
	for _, a := range x.agents {
		a.Evidence = unique(a.Evidence)
		r.Agents = append(r.Agents, *a)
		if a.Configured {
			r.Summary.Configured++
		}
		if a.Called > 0 {
			r.Summary.Observed++
		}
		r.Summary.Called += a.Called
		r.Summary.Linked += a.Linked
		r.Summary.Effects += a.Effects
		r.Summary.Delivered += a.Delivered
	}
	r.Summary.Pending = len(r.Gaps)
	slices.SortFunc(r.Agents, func(a, b Agent) int { return cmp.Compare(a.AgentID, b.AgentID) })
	slices.SortFunc(r.Links, func(a, b Link) int { return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.ID, b.ID)) })
	slices.SortFunc(r.Gaps, func(a, b Gap) int {
		return cmp.Or(cmp.Compare(a.MappingID, b.MappingID), cmp.Compare(a.AgentID, b.AgentID), cmp.Compare(a.Reason, b.Reason), slices.Compare(a.Evidence, b.Evidence))
	})
	return *r
}

func (x *review) gap(mapping, agent, reason string, items ...string) {
	action := catalog.Text{EN: "Confirm the exact mapping, connector, identity and deployment window.", ZH: "核对精确映射、连接器、身份和部署有效窗口。"}
	switch {
	case reason == "actor_unverified" || reason == "deployment_unverified":
		action = catalog.Text{EN: "Check the owner, active binding and identity_verified observation in the registered inventory.", ZH: "核对登记清单中的责任人、有效绑定和 identity_verified 身份观测。"}
	case reason == "delegation_unverified":
		action = catalog.Text{EN: "Check the delegation chain, authorities and revocations at the requested cutoffs.", ZH: "按指定时点核对委托链、授权来源及撤权记录。"}
	case reason == "mapping_predates_evidence":
		action = catalog.Text{EN: "Review the newly available evidence and issue a fresh mapping revision.", ZH: "请按最新已知证据重新审核并提供新版映射。"}
	case reason == "permit_inactive" || reason == "mapping_withdrawn":
		action = catalog.Text{EN: "Keep the association withdrawn. Obtain a new grant before reassessment.", ZH: "保持关联撤销状态，取得新授权后再复核。"}
	case strings.Contains(reason, "conflict"):
		action = catalog.Text{EN: "Resolve conflicting claims with the independent source owners.", ZH: "请独立来源负责人核清冲突的声明。"}
	case strings.Contains(reason, "transfer"):
		action = catalog.Text{EN: "Request a transfer record citing this exact business receipt.", ZH: "补充准确引用这笔业务回执的独立传输记录。"}
	case strings.Contains(reason, "receipt"):
		action = catalog.Text{EN: "Reconcile the call with a matching independent ledger receipt.", ZH: "请按同一调用核对独立业务账本回执。"}
	}
	x.report.Gaps = append(x.report.Gaps, Gap{MappingID: mapping, AgentID: agent, Reason: reason, Action: action, Evidence: unique(append([]string{}, items...))})
}
