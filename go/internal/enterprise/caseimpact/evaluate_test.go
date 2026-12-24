package caseimpact

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type fixture struct {
	Input
	assets catalog.Report
	events delegation.Report
	anchor Anchor
}

func encoded(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func exercise(t *testing.T, kind string) fixture {
	t.Helper()
	mapping, raw, d, err := Samples()
	if err != nil {
		t.Fatal(err)
	}
	a, err := catalog.Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	events, err := delegation.Evaluate(d)
	if err != nil {
		t.Fatal(err)
	}
	native, err := impact.Evaluate(encoded(t, mapping), a, events)
	if err != nil || native.Summary.Linked != 2 {
		t.Fatalf("original deployment mismatch: %v %+v", err, native.Gaps)
	}
	at := a.At.Add(-11 * time.Minute)
	hash := func(s string) string { return evidence.HashBytes([]byte(kind + s)) }
	anchor := Anchor{Kind: kind, Scope: a.Scope, At: at, KnownAt: at, ObservedAt: at.Add(-time.Minute), FreshUntil: at.Add(time.Hour),
		Authorities: []string{"platform-team", "vendor-assurance"}, Artifact: "r1"}
	anchor.Selection = Selection{CaseID: hash("case"), CaseDigest: hash("history"), SourceID: "runtime",
		SourceRunRef: hash("run"), ObservationRef: hash("observation")}
	wanted := "components"
	if kind == "ingress" {
		wanted = "gateway"
	}
	for _, b := range a.Bindings {
		if b.SourceID != wanted {
			continue
		}
		anchor.AssetID, anchor.Endpoint, anchor.AssetEvidence = b.AssetID, b.Endpoint, b.Evidence
		anchor.RouteRef, anchor.DependencyID, anchor.AdvisoryID = b.RouteRef, b.DependencyID, b.AdvisoryID
		for _, s := range a.Sources {
			if s.ID == b.SourceID {
				anchor.Connector, anchor.AssetAuthority = s.Connector, s.Authority
			}
		}
		if kind == "ingress" {
			anchor.SourceID, anchor.OwnerRef, anchor.LocalDeployment, anchor.Revision = "gateway", "team-support-mcp", "deployment-support-mcp", "gateway-v3"
		} else {
			anchor.OwnerRef, anchor.LocalDeployment, anchor.Revision, anchor.Version = "owner-mcp-live", "mcp-live", "runtime-rollback", "1.3.0"
		}
	}
	backend := Backend{DeploymentID: native.DeploymentID, DeploymentKey: native.DeploymentKey, Deployment: mapping.Permit.Deployment}
	attestor := impact.Source{SourceID: "proof-" + kind, Authority: "authority-" + kind, Connector: "feed-" + kind}
	grant := Approval{Window: catalog.Window{ValidFrom: anchor.ObservedAt, KnownAt: at.Add(time.Second), ValidUntil: at.Add(time.Hour)},
		Selection: anchor.Selection, Backend: backend, AuthorityRef: "approval-board", EvidenceRef: "grant-" + kind,
		MappingRef: mapping.Permit.EvidenceRef, Attestor: attestor}
	in := Input{Schema: InputSchema, Mode: "synthetic", Scope: a.Scope, At: a.At, KnownAt: a.KnownAt, Mapping: mapping, Approvals: []Approval{grant}}
	for _, change := range mapping.Mappings {
		c := change.Claim
		in.Witnesses = append(in.Witnesses, Witness{Scope: a.Scope, Backend: backend,
			Event:     delegation.Event{SourceID: attestor.SourceID, EvidenceRef: "actual-" + kind + "-" + c.CallID, At: c.Call.At, KnownAt: c.Call.KnownAt},
			PermitRef: grant.EvidenceRef, Connector: attestor.Connector, AuthorityRef: attestor.Authority, CaseID: anchor.CaseID,
			LocalDeployment: anchor.LocalDeployment, BindingID: anchor.Endpoint.BindingID, RouteRef: anchor.RouteRef,
			DependencyID: anchor.DependencyID, Revision: anchor.Revision, Version: anchor.Version, AgentID: c.AgentID,
			TaskID: c.TaskID, OperationID: c.OperationID, CallID: c.CallID, GrantID: c.GrantID, Tool: c.Permission.Tool, Target: c.Permission.Target,
			MappingID: change.ID, MappingRevision: change.Revision, RuntimeRef: c.RuntimeRef})
	}
	return fixture{in, a, events, anchor}
}

func (x fixture) review(t *testing.T) (View, impact.Report) {
	t.Helper()
	raw := encoded(t, x.Input)
	got, native, err := Evaluate(raw, x.assets, x.events, []Anchor{x.anchor})
	if err != nil || len(got.Cases) != 1 || got.Scope != x.Scope || got.Schema != ReportSchema {
		t.Fatal("invalid projection", err)
	}
	v := got.Cases[0]
	if v.Next.EN == "" || v.Next.ZH == "" || v.Summary.Linked != len(v.Links) || v.Summary.Pending != len(v.Gaps) ||
		v.OwnerRef != x.anchor.OwnerRef || v.CaseID != x.anchor.CaseID || v.Artifact != x.anchor.Artifact {
		t.Fatal("incomplete case view")
	}
	return v, native
}

func TestPairedProofs(t *testing.T) {
	for _, kind := range []string{"ingress", "supply"} {
		x := exercise(t, kind)
		v, native := x.review(t)
		if v.State != "linked" || v.Summary != native.Summary || v.Summary != (impact.Summary{Configured: 2, Observed: 1, Called: 2, Linked: 2, Effects: 2, Delivered: 1}) {
			t.Fatal(kind, v.State, v.Summary, v.Gaps, native.Summary)
		}
		if v.Agents[0].AgentID != "case-analyst" || !v.Agents[0].Configured || v.Agents[0].Called != 0 ||
			v.Agents[1].Effects != 2 || v.Agents[1].Delivered != 1 || v.Links[0].TransferID != "delivery-0" || v.Links[1].TransferID != "" {
			t.Fatal("borrowed the other principal or operation's result")
		}
		for i, l := range v.Links {
			if l.FindingID != native.Links[i].FindingID || !slices.Contains(l.Evidence, x.Witnesses[i].EvidenceRef) ||
				slices.Contains(l.Evidence, x.Witnesses[1-i].EvidenceRef) || slices.Contains(native.Links[i].Evidence, x.Witnesses[i].EvidenceRef) {
				t.Fatal("source link modified or proof crossed calls")
			}
		}
		x.Witnesses = append(x.Witnesses, x.Witnesses[0])
		x.Approvals = append(x.Approvals, x.Approvals[0])
		slices.Reverse(x.Witnesses)
		again, original := x.review(t)
		if !reflect.DeepEqual(v, again) || !reflect.DeepEqual(native, original) {
			t.Fatal("duplicate evidence changed the view")
		}
	}
}

func TestDoNotBorrowProofs(t *testing.T) {
	cases := map[string]func(*fixture){
		"call":                   func(x *fixture) { x.Witnesses[0].CallID = "wrong-call" },
		"operation":              func(x *fixture) { x.Witnesses[0].OperationID = x.Witnesses[1].OperationID },
		"runtime":                func(x *fixture) { x.Witnesses[0].RuntimeRef = x.Witnesses[1].RuntimeRef },
		"agency":                 func(x *fixture) { x.Witnesses[0].AgentID = "case-analyst" },
		"grant":                  func(x *fixture) { x.Witnesses[0].GrantID = "another-grant" },
		"target":                 func(x *fixture) { x.Witnesses[0].Target = "other-target" },
		"tool":                   func(x *fixture) { x.Witnesses[0].Tool = "other-tool" },
		"mapping":                func(x *fixture) { x.Witnesses[0].MappingRevision++ },
		"source":                 func(x *fixture) { x.Witnesses[0].SourceID = "another-provider" },
		"connector":              func(x *fixture) { x.Witnesses[0].Connector = "unapproved-connector" },
		"time":                   func(x *fixture) { x.Witnesses[0].At = x.Witnesses[0].At.Add(-time.Second) },
		"late":                   func(x *fixture) { x.Witnesses[0].KnownAt = x.KnownAt.Add(time.Second) },
		"after mapping":          func(x *fixture) { x.Witnesses[0].KnownAt = x.Mapping.Mappings[0].KnownAt.Add(time.Second) },
		"wrong binding":          func(x *fixture) { x.Witnesses[0].BindingID = "other" },
		"wrong deployment":       func(x *fixture) { x.Witnesses[0].DeploymentID = "other" },
		"wrong local deployment": func(x *fixture) { x.Witnesses[0].LocalDeployment = "other" },
		"version":                func(x *fixture) { x.Witnesses[0].Version = "1.3.1" },
		"revision":               func(x *fixture) { x.Witnesses[0].Revision = "runtime-upgraded" },
		"slot":                   func(x *fixture) { x.Witnesses[0].DependencyID = "secondary" },
		"reused evidence":        func(x *fixture) { x.Witnesses[0].EvidenceRef = x.Mapping.Mappings[0].Claim.Receipt.EvidenceRef },
		"conflict":               func(x *fixture) { row := x.Witnesses[0]; row.Version = "2.0"; x.Witnesses = append(x.Witnesses, row) },
		"removed":                func(x *fixture) { x.Witnesses = x.Witnesses[1:] },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			x := exercise(t, "supply")
			change(&x)
			v, native := x.review(t)
			if native.Summary.Linked != 2 || v.State != "partial" || v.Summary.Linked != 1 || v.Summary.Delivered != 0 ||
				v.Summary.Effects != 1 || v.Links[0].CallID != "call-1" || bytes.Contains(encoded(t, v), []byte("delivery-0")) {
				t.Fatal("outcome attached to wrong call", v.State, v.Summary, v.Gaps)
			}
		})
	}
}

func TestPartialIngressDoesNotDiscloseAnotherRoute(t *testing.T) {
	x := exercise(t, "ingress")
	x.Witnesses[0].RouteRef = "different.entry.example"
	v, _ := x.review(t)
	if v.Summary.Called != 1 || v.Summary.Linked != 1 || v.Summary.Effects != 1 || v.Summary.Delivered != 0 ||
		bytes.Contains(encoded(t, v), []byte("delivery-0")) || bytes.Contains(encoded(t, v), []byte("router-observation-0")) {
		t.Fatal("another route's results propagated")
	}
}
