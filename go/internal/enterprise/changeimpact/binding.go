package changeimpact

import (
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/toolchange"
)

func unique(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	slices.Sort(items)
	return slices.Compact(items)
}

func (x *sources) source(want impact.Source, role string) bool {
	for _, s := range x.catalog.Sources {
		if s.ID == want.SourceID && s.Role == role && s.Connector == want.Connector && s.Authority == want.Authority &&
			s.State == "reported" && s.BatchID != "" && pair(s.At, s.KnownAt) && !s.At.After(x.in.At) && !s.KnownAt.After(x.in.KnownAt) {
			return true
		}
	}
	return false
}

// Match the registered endpoint and a verified identity fact. A same-name
// object and an endpoint reused by another binding cannot establish identity.
func (x *sources) identity(want catalog.Endpoint, id, kind string) string {
	hits, ref := 0, ""
	for _, b := range x.catalog.Bindings {
		if b.AssetID != id || b.SourceID != want.SourceID {
			continue
		}
		hits++
		if b.Endpoint == want && b.Covers(x.in.At, x.in.KnownAt) {
			ref = b.Evidence
		}
	}
	if hits != 1 || ref == "" {
		return ""
	}
	for _, b := range x.catalog.Bindings {
		if b.Evidence == ref && b.Endpoint != want {
			return ""
		}
	}
	for _, a := range x.catalog.Assets {
		if a.ID == id && a.Kind == kind && a.Owner != "" && a.Attributes[want.SourceID+"/identity_verified"] == "yes" {
			return ref
		}
	}
	return ""
}

func (x *sources) configured(p Read) ([]string, string) {
	if !x.source(p.Inventory, "posture") || !x.source(p.Configuration, "potential") {
		return nil, "catalog_source_unavailable"
	}
	actor := x.identity(p.Actor, p.AgentID, "agent")
	deployment := x.identity(p.Deployment, p.DeploymentID, "mcp")
	if actor == "" || deployment == "" {
		return nil, "identity_unverified"
	}
	for _, edge := range x.catalog.Relations {
		if edge.Level == "potential" && edge.Kind == "can_use" && edge.SourceID == p.Configuration.SourceID &&
			edge.From == p.AgentID && edge.To == p.DeploymentID && p.Covers(edge.At, x.in.KnownAt) && !edge.At.After(x.in.At) &&
			slices.Contains(edge.Evidence, actor) && slices.Contains(edge.Evidence, deployment) {
			return append([]string{actor, deployment}, edge.Evidence...), ""
		}
	}
	return nil, "configuration_edge_missing"
}

func (x *sources) permit(p Read, t toolchange.Review) string {
	if p.DeploymentID == "" {
		return "grant_missing"
	}
	if p.Binding != t.Binding || p.GraphRef != t.GraphRef || p.Deployment.BindingID != t.BindingID || p.Deployment.ExternalRef != t.ToolRef ||
		p.Actor.SourceID != p.Inventory.SourceID || p.Deployment.SourceID != p.Inventory.SourceID || p.Actor == p.Deployment {
		return "grant_binding_mismatch"
	}
	if !distinct(p.Inventory.SourceID, p.Configuration.SourceID, p.Routes.SourceID) ||
		!distinct(p.Inventory.Connector, p.Configuration.Connector) ||
		!distinct(p.AuthorityRef, t.OwnerRef, p.Inventory.Authority, p.Configuration.Authority, p.Routes.AuthorityRef) {
		return "authority_conflict"
	}
	if !p.Covers(x.in.At, x.in.KnownAt) || !p.Covers(x.in.KnownAt, x.in.KnownAt) ||
		!p.Covers(t.BaselineAt, x.in.KnownAt) || !p.Covers(t.CandidateAt, x.in.KnownAt) || !p.Covers(t.GraphAt, x.in.KnownAt) {
		return "grant_inactive"
	}
	return ""
}

func (x *sources) settings(d Deployment) string {
	b, p, c := d.Baseline, d.Previous, d.Candidate
	if b == nil || p == nil || c == nil {
		return "setting_missing"
	}
	if b.EvidenceRef != d.Read.BaselineRef || p.EvidenceRef != d.Read.PreviousRef || c.EvidenceRef != d.Read.CandidateRef {
		return "setting_binding_mismatch"
	}
	if !b.At.Before(p.At) || !p.At.Before(c.At) {
		return "setting_time_mismatch"
	}
	for _, s := range []*Setting{b, p, c} {
		if s.BindingID != d.Read.BindingID || s.ModelID != d.Read.ModelID || s.PolicyID != d.Read.PolicyID {
			return "setting_binding_mismatch"
		}
		if s.At.After(x.in.At) || s.KnownAt.After(x.in.KnownAt) {
			return "setting_not_visible"
		}
		if !d.Read.Covers(s.At, x.in.KnownAt) {
			return "grant_inactive"
		}
	}
	return ""
}

// Scope and proof checks are common to both computations. Neither uses
// a derived posting as evidence of authorization or primary completeness.
type context struct {
	tool       toolchange.Review
	deployment Deployment
	review     Review
	authorized bool
	evidence   []string
}

func (x *sources) bind(t toolchange.Review) *context {
	c := &context{tool: t, review: Review{DeploymentID: t.DeploymentID, BindingID: t.BindingID, OwnerRef: t.OwnerRef, Name: t.Name, Changes: []string{}, Gaps: []string{}}}
	for _, d := range x.in.Deployments {
		if d.Read.DeploymentID == t.DeploymentID {
			c.deployment = d
			break
		}
	}
	d := c.deployment
	r := &c.review
	if gap := x.permit(d.Read, t); gap != "" {
		r.Gaps = []string{gap}
		return c
	}
	if gap := x.settings(d); gap != "" {
		c.authorized = gap != "grant_inactive" && gap != "setting_binding_mismatch"
		r.Gaps = []string{gap}
		return c
	}
	c.authorized = true
	refs, gap := x.configured(d.Read)
	if gap != "" {
		r.Gaps = []string{gap}
		return c
	}
	r.AgentID = d.Read.AgentID
	r.ModelBefore, r.ModelAfter = d.Baseline.ModelRevision, d.Candidate.ModelRevision
	c.evidence = append(refs, t.ReadRef, t.GraphRef, t.BaselineRef, t.CandidateRef, d.Read.EvidenceRef, d.Baseline.EvidenceRef, d.Previous.EvidenceRef, d.Candidate.EvidenceRef)
	for _, v := range t.Changes {
		r.Changes = append(r.Changes, "tool."+v.Part)
	}
	if r.ModelBefore != r.ModelAfter {
		r.Changes = append(r.Changes, "model.revision")
	}
	if !slices.Equal(d.Baseline.AllowedActions, d.Candidate.AllowedActions) {
		r.Changes = append(r.Changes, "policy.actions")
	}
	if d.Baseline.ApprovalAbove != d.Candidate.ApprovalAbove && (len(d.Baseline.AllowedActions) > 0 || len(d.Candidate.AllowedActions) > 0) {
		r.Changes = append(r.Changes, "policy.approval")
	}
	r.Changes = unique(r.Changes)
	for _, e := range t.Expansion {
		r.Gaps = append(r.Gaps, "tool."+e)
	}
	return c
}

func (x *sources) routeGap(c *context, id string) string {
	p := c.deployment.Read
	m, ok := x.current[id]
	if !ok {
		return "route_missing"
	}
	if x.incomplete[id] {
		return "route_history_gap"
	}
	if m.Execution == "model" && m.ModelID == "" {
		return "route_model_missing"
	}
	if m.Binding != p.Binding || m.AgentID != p.AgentID || m.Actor != p.Actor || m.SourceRef != p.Routes.SourceID || m.PolicyID != p.PolicyID ||
		(m.ModelID != "" && m.ModelID != p.ModelID) {
		return "route_binding_mismatch"
	}
	if !p.Covers(m.At, x.in.KnownAt) {
		return "route_outside_grant"
	}
	if m.At.Before(c.tool.GraphAt) {
		return "route_predates_graph"
	}
	return ""
}

func (x *sources) task(c *context, id string) Task {
	r := c.review
	t := Task{TaskID: id, DeploymentID: r.DeploymentID, BindingID: r.BindingID, AgentID: r.AgentID, OwnerRef: r.OwnerRef, Authorized: c.authorized,
		Gaps: slices.Clone(r.Gaps), Evidence: []string{}, PreviousReasons: []string{}, IncrementalReasons: []string{}, FullReasons: []string{}}
	if len(t.Gaps) > 0 {
		return t
	}
	if gap := x.routeGap(c, id); gap != "" {
		t.Gaps = []string{gap}
		t.Authorized = !strings.Contains(gap, "binding_mismatch") && gap != "route_outside_grant"
		if !t.Authorized {
			t.AgentID = ""
		}
		return t
	}
	t.Evidence = unique(append(slices.Clone(c.evidence), x.current[id].EvidenceRef))
	return t
}
