package workbench

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/caseimpact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const caseImpactBundleSchema = "catchclaw.case-impact-bundle/v1"

type caseImpactBundle struct {
	Schema     string            `json:"schema"`
	Mode       string            `json:"mode"`
	Reports    []json.RawMessage `json:"reports"`
	Assets     json.RawMessage   `json:"assets"`
	Delegation json.RawMessage   `json:"delegation"`
	Impact     json.RawMessage   `json:"impact"`
}

// The CLI and the built-in exercise use a private snapshot, the ordinary
// report importer and the same domain evaluators as an interactive session.
func caseImpactSnapshot(files []Artifact, assets, actions []byte) (snapshot, error) {
	w, err := (snapshot{}).merge(files)
	if err != nil {
		return snapshot{}, errors.New("invalid case impact reports")
	}
	w.analyses = map[string]analysis{}
	for _, source := range []struct {
		name   string
		raw    []byte
		module module
	}{
		{"catalog", assets, catalogModule()}, {"delegation", actions, delegationModule()},
	} {
		r, err := source.module.evaluate(source.raw, w)
		if err != nil || r.bindInput(source.module, source.raw) != nil {
			return snapshot{}, errors.New("invalid paired deployment sources")
		}
		w.analyses[source.name] = r
	}
	scope := w.analyses["catalog"].scope
	if scope != w.analyses["delegation"].scope {
		return snapshot{}, errors.New("deployment source scopes differ")
	}
	for _, c := range w.Cases {
		if !scope.allows(c.Scope) {
			return snapshot{}, errors.New("case outside the deployment scope")
		}
	}
	return w, nil
}

// Only fixed, bundled synthetic evidence reaches the fixture constructor.
// Uploaded inputs can be compared but never cause this function to create
// an approval or issue a witness for a caller-specified deployment.
func caseImpactExercise() ([]Artifact, map[string][]byte, error) {
	var files []Artifact
	for _, name := range []string{"ingress-mcp-repair.json", "ingress-recurrence.json", "supply-mcp-repair.json", "supply-recurrence.json"} {
		raw, err := samples.ReadFile("sample/" + name)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, Artifact{Filename: name, Raw: raw})
	}
	mapping, assets, actions, err := caseimpact.Samples()
	if err != nil {
		return nil, nil, err
	}
	w, err := caseImpactSnapshot(files, assets, actions)
	if err != nil {
		return nil, nil, err
	}
	inventory := w.analyses["catalog"].report.(catalog.Report)
	anchors := w.caseAnchors(inventory)
	if len(anchors) != 2 {
		return nil, nil, errors.New("missing synthetic case anchors")
	}
	in := caseimpact.Input{Schema: caseImpactSchema, Mode: "synthetic", Scope: inventory.Scope, At: inventory.At, KnownAt: inventory.KnownAt, Mapping: mapping}
	backend := caseimpact.Backend{DeploymentID: mapping.Permit.DeploymentID, Deployment: mapping.Permit.Deployment}
	for _, a := range inventory.Assets {
		if a.ID == backend.DeploymentID {
			backend.DeploymentKey = a.Key
		}
	}
	for _, a := range anchors {
		if a.Conflict || a.Kind == "ingress" && (a.AssetID != "support-mcp" || a.Revision != "gateway-v3") ||
			a.Kind == "supply" && (a.AssetID != "mcp-live" || a.Revision != "runtime-rollback" || a.Version != "1.3.0") {
			return nil, nil, errors.New("unexpected synthetic revision")
		}
		issuer := impact.Source{SourceID: "receipt-" + a.Kind, Authority: "attestation-" + a.Kind, Connector: "observation-" + a.Kind}
		approval := caseimpact.Approval{
			Window:    catalog.Window{ValidFrom: a.ObservedAt, KnownAt: a.KnownAt.Add(time.Second), ValidUntil: a.At.Add(time.Hour)},
			Selection: a.Selection, Backend: backend, AuthorityRef: "incident-review-board", EvidenceRef: "permitted-" + a.Kind,
			MappingRef: mapping.Permit.EvidenceRef, Attestor: issuer}
		in.Approvals = append(in.Approvals, approval)
		for _, m := range mapping.Mappings {
			c := m.Claim
			w := caseimpact.Witness{Scope: inventory.Scope, Backend: backend,
				PermitRef: approval.EvidenceRef, Connector: issuer.Connector, AuthorityRef: issuer.Authority,
				CaseID: a.CaseID, LocalDeployment: a.LocalDeployment, BindingID: a.Endpoint.BindingID, RouteRef: a.RouteRef,
				DependencyID: a.DependencyID, Revision: a.Revision, Version: a.Version, AgentID: c.AgentID,
				TaskID: c.TaskID, OperationID: c.OperationID, CallID: c.CallID, GrantID: c.GrantID, Tool: c.Permission.Tool,
				Target: c.Permission.Target, MappingID: m.ID, MappingRevision: m.Revision, RuntimeRef: c.RuntimeRef}
			w.At, w.KnownAt = c.Call.At, c.Call.KnownAt
			w.SourceID, w.EvidenceRef = issuer.SourceID, "observed-"+a.Kind+"-"+c.CallID
			in.Witnesses = append(in.Witnesses, w)
		}
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, nil, err
	}
	return files, map[string][]byte{"catalog": assets, "delegation": actions, "impact": raw}, nil
}

func caseImpactTemplate() []byte {
	files, inputs, err := caseImpactExercise()
	if err != nil {
		return nil
	}
	b := caseImpactBundle{Schema: caseImpactBundleSchema, Mode: "synthetic", Assets: inputs["catalog"], Delegation: inputs["delegation"], Impact: inputs["impact"]}
	for _, f := range files {
		b.Reports = append(b.Reports, f.Raw)
	}
	raw, _ := json.MarshalIndent(b, "", "  ")
	return raw
}

// The built-in case reports are imported only in a fresh workspace. An
// operator can re-evaluate the bundled mapping against a matching retained
// exercise. This command always starts with its own isolated material.
func caseImpactModule() module {
	return module{sample: caseImpactTemplate, transient: true, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		var b caseImpactBundle
		if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &b) != nil ||
			b.Schema != caseImpactBundleSchema || b.Mode != "synthetic" || len(b.Reports) == 0 || len(b.Reports) > maxReports {
			return analysis{}, errors.New("expected a bounded case impact bundle")
		}
		original, e1 := evidence.HashJSON(raw)
		typed, e2 := evidence.HashValue(b)
		if e1 != nil || e2 != nil || original != typed {
			return analysis{}, errors.New("ambiguous case impact document")
		}
		files := make([]Artifact, 0, len(b.Reports))
		for i, r := range b.Reports {
			files = append(files, Artifact{Filename: fmt.Sprintf("case-%d.json", i), Raw: r})
		}
		w, err := caseImpactSnapshot(files, b.Assets, b.Delegation)
		if err != nil {
			return analysis{}, err
		}
		r, err := resolveCaseImpact(b.Impact, w)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: r.scope, at: r.at, knownAt: r.knownAt, report: r.caseImpact.Report}, nil
	}}
}
