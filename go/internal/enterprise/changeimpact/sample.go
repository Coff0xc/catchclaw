package changeimpact

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/toolchange"
)

func instant(hour, minute int) time.Time {
	return time.Date(2026, 12, 20, hour, minute, 0, 0, time.UTC)
}

// Start with the deployment exercise's synthetic catalog projections. Keep
// only the registration and configured edges needed here. A configured
// dependency is not evidence that either agent made a call.
func inventory(in *Input) error {
	_, raw, _, err := impact.Samples("default")
	a := &in.Assets
	if err != nil || json.Unmarshal(raw, a) != nil || len(a.Assets) != 3 || len(a.Bindings) != 3 || len(a.Sources) != 3 ||
		len(a.Batches) != 3 || len(a.Batches[0].Facts) != 3 || len(a.Batches[1].Links) != 2 {
		return ErrInput
	}
	a.At, a.KnownAt = in.At, in.KnownAt
	a.Assets, a.Bindings, a.Sources, a.Batches = a.Assets[:2], a.Bindings[:2], a.Sources[:2], a.Batches[:2]
	a.Batches[0].Facts = a.Batches[0].Facts[:2]
	for i, t := range in.Tools.Deployments {
		id := t.DeploymentID
		ep := catalog.Endpoint{SourceID: a.Sources[0].ID, ExternalRef: t.ToolRef, BindingID: t.BindingID}
		a.Assets = append(a.Assets, catalog.Registration{ID: id, Name: "Shared account service", Kind: "mcp", Owner: t.OwnerRef})
		a.Bindings = append(a.Bindings, catalog.Binding{Endpoint: ep, Window: a.Bindings[0].Window, AssetID: id, Evidence: "registered-" + id})
		a.Batches[0].Facts = append(a.Batches[0].Facts, catalog.Fact{ExternalRef: ep.ExternalRef, BindingID: ep.BindingID,
			Attributes: map[string]string{"identity_verified": "yes"}, Evidence: "identity-" + id})
		a.Batches[1].Links[i].To = ep
	}
	return nil
}

func specimen(in *Input, i int, t toolchange.Deployment) {
	id := t.DeploymentID
	a := in.Assets
	source := func(s catalog.Source) impact.Source {
		return impact.Source{SourceID: s.ID, Connector: s.Connector, Authority: s.Authority}
	}
	p := Read{
		Permit:  toolchange.Permit{Binding: t.Binding, Window: t.Read.Window, AuthorityRef: "change-review-board", EvidenceRef: "change-review-" + id},
		AgentID: a.Assets[i].ID, Actor: a.Bindings[i].Endpoint, Deployment: a.Bindings[2+i].Endpoint,
		Inventory: source(a.Sources[0]), Configuration: source(a.Sources[1]),
		Routes:   impact.Authority{SourceID: "routing-config", AuthorityRef: "routing-office"},
		GraphRef: t.Graph.EvidenceRef, ModelID: id + "-model", PolicyID: id + "-policy",
		BaselineRef: id + "-released", PreviousRef: id + "-prior", CandidateRef: id + "-proposed",
	}
	setting := func(ref string, at time.Time) *Setting {
		return &Setting{BindingID: p.BindingID, ModelID: p.ModelID, PolicyID: p.PolicyID, EvidenceRef: ref, At: at, KnownAt: at.Add(5 * time.Minute), ModelRevision: "chat-r7", PolicyRevision: "rule-r1",
			AllowedActions: []string{"read", "authorize", "deliver", "guidance"}, ApprovalAbove: 1000}
	}
	d := Deployment{Read: p, Baseline: setting(p.BaselineRef, instant(10, 0)), Previous: setting(p.PreviousRef, instant(10, 30)), Candidate: setting(p.CandidateRef, instant(11, 0))}
	if i == 0 {
		d.Previous.ModelRevision = "chat-preview"
	} else {
		d.Previous.PolicyRevision = "rule-preview"
		d.Previous.ApprovalAbove = 500
	}
	in.Deployments = append(in.Deployments, d)
	for j, task := range t.Graph.Tasks {
		m := Route{Binding: t.Binding, AgentID: p.AgentID, Actor: p.Actor, SourceRef: p.Routes.SourceID, TaskID: task.ID,
			Version: 1, At: instant(12, 11), KnownAt: instant(12, 20), EvidenceRef: "route-" + task.ID,
			Execution: "direct", PolicyID: p.PolicyID, Action: d.Baseline.AllowedActions[j], Units: 1}
		if j == 1 {
			m.Units = 900
		}
		if j >= 2 {
			m.Execution = "model"
			m.ModelID = p.ModelID
		}
		in.Routes = append(in.Routes, m)
	}
}

func template(name string) (Input, error) {
	variant := "required"
	switch name {
	case "model", "policy", "semantic-noop":
		variant = "key-order"
	case "legacy":
		variant = "protocol"
	case "missing-primary-edge":
		variant = "missing-edge"
	case "default", "tool", "missing-edge", "damaged-index", "stale-index", "disagreement", "before-correction", "corrected",
		"before-revocation", "revoked", "scope-loss", "missing-fact", "retry", "rollback":
	default:
		return Input{}, ErrInput
	}
	raw, err := toolchange.Scenario(variant)
	in := Input{Schema: InputSchema, Mode: "synthetic", At: instant(12, 30), KnownAt: instant(12, 55)}
	if name == "before-correction" || name == "before-revocation" {
		in.KnownAt = instant(12, 40)
	}
	if err != nil || json.Unmarshal(raw, &in.Tools) != nil || len(in.Tools.Deployments) != 2 {
		return Input{}, ErrInput
	}
	in.Scope = in.Tools.Scope
	in.Tools.At, in.Tools.KnownAt = in.At, in.KnownAt
	if err := inventory(&in); err != nil {
		return Input{}, err
	}
	for i, t := range in.Tools.Deployments {
		if len(t.Graph.Tasks) != 4 {
			return Input{}, ErrInput
		}
		specimen(&in, i, t)
	}
	a := in.Deployments[1].Candidate
	if name != "tool" && name != "legacy" && name != "semantic-noop" {
		if name != "policy" {
			a.ModelRevision = "chat-r8"
		}
		if name != "model" {
			a.PolicyRevision = "rule-r2"
			a.ApprovalAbove = 500
		}
	}
	switch name {
	case "semantic-noop":
		a.PolicyRevision = "rule-renamed"
		slices.Reverse(a.AllowedActions)
	case "retry":
		in.Assets.Batches = append(in.Assets.Batches, in.Assets.Batches...)
		slices.Reverse(in.Assets.Batches)
		in.Routes = append(in.Routes, in.Routes...)
		slices.Reverse(in.Routes)
	case "scope-loss":
		in.Deployments[0].Read.Deployment.BindingID = "support-rebound"
	case "missing-fact":
		in.Deployments[1].Candidate = nil
	case "before-revocation", "revoked":
		p := &in.Deployments[0].Read
		p.RevokedAt, p.RevocationKnownAt = instant(12, 19), instant(12, 45)
	case "before-correction", "corrected":
		fix := in.Routes[5]
		in.Routes[5].Binding = in.Tools.Deployments[0].Binding
		fix.Version, fix.KnownAt, fix.EvidenceRef = 2, instant(12, 45), "route-warehouse-authorize-correction"
		in.Routes = append(in.Routes, fix)
	}
	return in, nil
}

func sampleIndex(in Input, name string) (json.RawMessage, error) {
	switch name {
	case "rollback", "legacy", "missing-primary-edge", "scope-loss", "missing-fact", "revoked", "before-correction":
		return nil, nil
	case "stale-index":
		var err error
		in, err = template("tool")
		if err != nil {
			return nil, err
		}
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	data, err := BuildIndex(raw)
	if err != nil {
		return nil, err
	}
	var idx index
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, err
	}
	switch name {
	case "missing-edge":
		idx.Edges = slices.DeleteFunc(idx.Edges, func(p posting) bool { return p.TaskID == "warehouse-deliver" && p.Part == "model" })
		return idx.encode()
	case "disagreement":
		for i, p := range idx.Edges {
			if p.TaskID == "warehouse-authorize" && p.Part == "policy" {
				idx.Edges[i].Units = 1
			}
		}
		return idx.encode()
	case "damaged-index":
		idx.Digest = "corrupted"
		return json.Marshal(idx)
	}
	return data, nil
}

// Scenario emits original records and an optional derived posting list.
// No expected outcome, method, task label or scenario ID is accepted as input.
func Scenario(name string) ([]byte, error) {
	in, err := template(name)
	if err != nil {
		return nil, err
	}
	in.Index, err = sampleIndex(in, name)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(in, "", "  ")
}

func Sample() []byte { raw, _ := Scenario("default"); return raw }
