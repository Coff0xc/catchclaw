package caseimpact

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// Samples builds separate, synthetic exports. Keep the existing shared
// deployment scenario byte-for-byte intact. The two observed calls in this
// exercise occur after the gateway and component rollback read-backs.
func Samples() (impact.Input, []byte, []byte, error) {
	mapping, inventory, actions, err := impact.Samples("default")
	var m impact.Input
	var a catalog.Input
	var d delegation.Document
	if err != nil || json.Unmarshal(mapping, &m) != nil || json.Unmarshal(inventory, &a) != nil || json.Unmarshal(actions, &d) != nil {
		return impact.Input{}, nil, nil, errors.New("invalid built-in deployment sources")
	}
	const offset = 12 * time.Minute
	m.At = m.At.Add(offset)
	a.At, d.At = m.At, m.At
	move := func(event *delegation.Event) {
		event.At = event.At.Add(offset)
		event.KnownAt = event.KnownAt.Add(offset)
	}
	for i := range m.Mappings {
		change := &m.Mappings[i]
		change.KnownAt = change.KnownAt.Add(offset)
		c := change.Claim
		move(&c.Call.Event)
		move(&c.Receipt.Event)
		if c.Transfer != nil {
			move(&c.Transfer.Event)
		}
	}
	for i := range d.Calls {
		move(&d.Calls[i].Event)
	}
	for i := range d.Receipts {
		move(&d.Receipts[i].Event)
	}
	for i := range d.Transfers {
		move(&d.Transfers[i].Event)
	}
	for i := range a.Batches {
		b := &a.Batches[i]
		b.At, b.KnownAt = b.At.Add(offset), b.KnownAt.Add(offset)
		for j := range b.Links {
			b.Links[j].At = b.Links[j].At.Add(offset)
		}
	}
	for i, r := range a.Assets {
		if r.ID == m.Permit.DeploymentID {
			a.Assets[i] = catalog.Registration{ID: "mcp-live", Kind: "mcp", Name: "Catalog service", Owner: "owner-mcp-live"}
		}
	}
	for i, b := range a.Bindings {
		if b.AssetID == m.Permit.DeploymentID {
			a.Bindings[i].AssetID = "mcp-live"
		}
	}
	m.Permit.DeploymentID = "mcp-live"
	a.Kinds = append(a.Kinds, catalog.Kind{ID: "endpoint", Title: catalog.Text{EN: "MCP entrance", ZH: "MCP 入口"}})
	a.Assets = append(a.Assets, catalog.Registration{ID: "support-mcp", Kind: "endpoint", Name: "Support MCP", Owner: "team-support-mcp"})
	add := func(connector, authority string, b catalog.Binding, fields map[string]string) {
		a.Sources = append(a.Sources, catalog.Source{ID: b.SourceID, Role: "posture", Connector: connector, Authority: authority,
			Window: b.Window, MaxAgeSeconds: 3600})
		a.Bindings = append(a.Bindings, b)
		a.Batches = append(a.Batches, catalog.Batch{Scope: a.Scope, ID: b.SourceID + "-snapshot", SourceID: b.SourceID, DataClass: "synthetic",
			At: a.At.Add(-time.Minute), KnownAt: a.At, Complete: true,
			Facts: []catalog.Fact{{ExternalRef: b.ExternalRef, BindingID: b.BindingID, Attributes: fields, Evidence: b.SourceID + "-readback"}}})
	}
	window := a.Bindings[0].Window
	add("public-ingress", "entrance-register", catalog.Binding{
		Endpoint: catalog.Endpoint{SourceID: "gateway", ExternalRef: "support-mcp", BindingID: "support-mcp-binding-v1"},
		Window:   window, AssetID: "support-mcp", Evidence: "approved-entrance-identity", RouteRef: "support-mcp.entry.example"},
		map[string]string{"identity_verified": "yes", "revision": "gateway-v3"})
	add("dependency-inventory", "component-register", catalog.Binding{
		Endpoint: catalog.Endpoint{SourceID: "components", ExternalRef: "mcp-live", BindingID: "mcp-live-v1"},
		Window:   window, AssetID: "mcp-live", Evidence: "approved-component-identity", DependencyID: "primary", AdvisoryID: "DEMO-MCP-01",
		Component: &ingest.SupplyComponent{Kind: "mcp_service", Publisher: "cirrus", Product: "catalog-mcp", Origin: "registry-b"}},
		map[string]string{"identity_verified": "yes", "revision": "runtime-rollback", "resolved_version": "1.3.0"})
	assets, err := json.Marshal(a)
	if err != nil {
		return impact.Input{}, nil, nil, err
	}
	events, err := json.Marshal(d)
	return m, assets, events, err
}
