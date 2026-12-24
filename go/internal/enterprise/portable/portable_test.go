package portable

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

type exercise struct {
	in    Input
	bom   bom
	trace traceExport
}

func jsonOf(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fixture(t *testing.T) exercise {
	t.Helper()
	var x exercise
	if err := json.Unmarshal(Sample(), &x.in); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(x.in.Exports[0].Data, &x.bom); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(x.in.Exports[1].Data, &x.trace); err != nil {
		t.Fatal(err)
	}
	return x
}

func (x exercise) raw(t *testing.T) []byte {
	t.Helper()
	x.in.Exports = slices.Clone(x.in.Exports)
	x.in.Exports[0].Data = jsonOf(t, x.bom)
	x.in.Exports[1].Data = jsonOf(t, x.trace)
	return jsonOf(t, x.in)
}

func (x exercise) span() *span { return &x.trace.Resources[0].Scopes[0].Spans[0] }

func assets(t *testing.T) catalog.Report {
	t.Helper()
	r, err := catalog.Evaluate(catalog.Sample())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func project(t *testing.T, raw []byte) Report {
	t.Helper()
	r, err := Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func linked(t *testing.T, raw []byte, a catalog.Report) Report {
	t.Helper()
	r, err := EvaluateWithCatalog(raw, a)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func find(t *testing.T, r Report, level, from, to string) Candidate {
	t.Helper()
	for _, c := range r.Candidates {
		if c.Level == level && c.FromRef == from && c.ToRef == to {
			return c
		}
	}
	t.Fatalf("missing %s %s -> %s", level, from, to)
	return Candidate{}
}

func TestSampleCandidatesOnly(t *testing.T) {
	independent := Sample()
	independent[0] = '!'
	raw := Sample()
	unlinked := project(t, raw)
	want := Summary{Inventory: 6, Dependencies: 5, Calls: 3, Pending: 14, UnknownVersions: 1}
	if unlinked.Schema != ReportSchema || unlinked.Summary != want || !slices.Equal(unlinked.Profiles, []string{CycloneDXProfile, OTLPProfile}) {
		t.Fatalf("standalone %+v", unlinked.Summary)
	}
	for _, c := range unlinked.Candidates {
		if c.State != "needs_evidence" || c.FromAssetID != "" || c.ToAssetID != "" || len(c.Evidence) != 1 {
			t.Fatal("inferred an asset without bindings", c)
		}
	}
	report := linked(t, raw, assets(t))
	want.Mapped, want.Pending = 10, 4
	if report.Summary != want || len(report.Candidates) != 14 {
		t.Fatalf("linked %+v", report.Summary)
	}
	t.Logf("standalone %+v, linked %+v", unlinked.Summary, report.Summary)
	m := find(t, report, "inventory", "mcp-live", "")
	if m.FromAssetID != "mcp-live" || m.Version != "1.3.0" || m.State != "mapped" || !slices.Contains(m.Evidence, "ai-inventory-v1#/components/1") {
		t.Fatal(m)
	}
	pending := find(t, report, "inventory", "mcp-unknown", "")
	if pending.Reason != "unknown_version" || pending.FromAssetID != "mcp-unknown" || pending.State != "needs_evidence" {
		t.Fatal(pending)
	}
	edge := find(t, report, "potential", "ref-agent-support", "mcp-live")
	call := find(t, report, "called", "worker-42", "runtime-green")
	if edge.FromAssetID != "agent-support" || edge.ToAssetID != "mcp-live" || edge.Kind != "depends_on" || call.FromAssetID != edge.FromAssetID || call.ToAssetID != edge.ToAssetID ||
		call.Kind != "execute_tool" || call.ID == edge.ID || call.EndAt.Sub(call.At) != 280*time.Millisecond || !slices.Contains(call.Evidence, "catalog:map-runtime-mcp-live") {
		t.Fatal(edge, call)
	}
	missing := find(t, report, "called", "worker-42", "guest-helper")
	if missing.State != "needs_evidence" || missing.Reason != "binding_unavailable" || missing.ToAssetID != "" || missing.FromAssetID != "agent-support" {
		t.Fatal(missing)
	}
	for i, c := range report.Candidates {
		if c.ID != unlinked.Candidates[i].ID || !slices.Contains([]string{"inventory", "potential", "called"}, c.Level) {
			t.Fatal("identity or evidence elevated", c)
		}
	}
	output := string(jsonOf(t, report))
	for _, private := range []string{"DEMO_PRIVATE", "gen_ai.input", "gen_ai.output", "4bf92f3577b34da6", "00f067aa0ba902b", "authorization", "business_effect", "transferred"} {
		if strings.Contains(output, private) {
			t.Fatalf("unexpected report field %q", private)
		}
	}
}

func TestDropsContentEvenWhenPrivateFieldsChange(t *testing.T) {
	x := fixture(t)
	want := jsonOf(t, project(t, x.raw(t)))
	x.bom.Components[1].Name = "DEMO_PRIVATE_NEW_NAME"
	*x.bom.Components[0].Description = "DEMO_PRIVATE_CHANGED"
	x.bom.Metadata.Properties = append(x.bom.Metadata.Properties, property{"unrelated", "DEMO_PRIVATE_METADATA"})
	x.span().Name = "DEMO_PRIVATE_CHANGED"
	x.span().TraceState = new("DEMO_PRIVATE_STATE")
	x.span().Attributes = append(x.span().Attributes,
		attribute{"authorization", json.RawMessage(`{"stringValue":"DEMO_PRIVATE_AUTH"}`)},
		attribute{"gen_ai.tool.call.result", json.RawMessage(`{"kvlistValue":{"values":[{"key":"password","value":{"stringValue":"DEMO_PRIVATE_NESTED"}}]}}`)})
	x.trace.Resources[0].Scopes[0].Scope = json.RawMessage(`{"name":"DEMO_PRIVATE_INSTRUMENTATION"}`)
	x.trace.Resources[0].Scopes[0].Spans[2].Status.Message = new("DEMO_PRIVATE_CHANGED")
	if !bytes.Equal(want, jsonOf(t, project(t, x.raw(t)))) {
		t.Fatal("private data influenced output or identifiers")
	}
	x.bom.Components[1].Version = new("DEMO_PRIVATE_LABEL")
	r := project(t, x.raw(t))
	if r.Summary.UnknownVersions != 2 || bytes.Contains(jsonOf(t, r), []byte("DEMO_PRIVATE")) {
		t.Fatal("free-form release label escaped")
	}
}

func TestScopedSnapshotAndCurrentBindings(t *testing.T) {
	raw := Sample()
	for _, mutate := range []func(*catalog.Report){
		func(r *catalog.Report) { r.TenantID = "foreign" },
		func(r *catalog.Report) { r.Environment = "different" },
		func(r *catalog.Report) { r.Region = "elsewhere" },
		func(r *catalog.Report) { r.Mode = "production" },
		func(r *catalog.Report) { r.Schema = "different" },
		func(r *catalog.Report) { r.At = r.At.Add(-time.Second) },
		func(r *catalog.Report) { r.KnownAt = r.KnownAt.Add(time.Second) },
		func(r *catalog.Report) { r.Bindings = append(r.Bindings, r.Bindings[0]) },
	} {
		a := assets(t)
		mutate(&a)
		if _, err := EvaluateWithCatalog(raw, a); err == nil {
			t.Fatal("accepted incompatible catalog")
		}
	}
	a := assets(t)
	for i, b := range a.Bindings {
		if b.SourceID == "runtime" && b.ExternalRef == "runtime-green" {
			a.Bindings[i].ValidFrom = a.At.Add(-5 * time.Minute)
		}
	}
	r := linked(t, raw, a)
	if find(t, r, "called", "worker-42", "runtime-green").ToAssetID != "" || find(t, r, "inventory", "mcp-live", "").FromAssetID != "mcp-live" {
		t.Fatal("out-of-window binding joined")
	}
	for i, s := range a.Sources {
		if s.ID == "components" {
			a.Sources[i].State = "stale"
		}
	}
	r = linked(t, raw, a)
	if find(t, r, "inventory", "mcp-live", "").FromAssetID != "" {
		t.Fatal("stale source used")
	}
	x := fixture(t)
	(*x.bom.Components[1].Properties)[1].Value = "replacement"
	if find(t, linked(t, x.raw(t), assets(t)), "inventory", "mcp-live", "").FromAssetID != "" {
		t.Fatal("same name joined on wrong binding")
	}
}

func TestDeduplicateAndRejectConflicts(t *testing.T) {
	x := fixture(t)
	want := project(t, Sample())
	in := x.in
	slices.Reverse(in.Exports)
	if !bytes.Equal(jsonOf(t, want), jsonOf(t, project(t, jsonOf(t, in)))) {
		t.Fatal("export order affected projection")
	}
	in.Exports = append(in.Exports, in.Exports...)
	got := project(t, jsonOf(t, in))
	if got.Summary.Duplicates != 14 || !bytes.Equal(jsonOf(t, got.Candidates), jsonOf(t, want.Candidates)) {
		t.Fatal(got.Summary)
	}
	x = fixture(t)
	other := x.in.Exports[1]
	other.ID = "trace-copy"
	x.span().TraceID = strings.ToUpper(x.span().TraceID)
	x.span().SpanID = strings.ToUpper(x.span().SpanID)
	other.Data = jsonOf(t, x.trace)
	x.in.Exports = append(x.in.Exports, other)
	got = project(t, jsonOf(t, x.in))
	if got.Summary.Duplicates != 3 || len(find(t, got, "called", "worker-42", "runtime-green").Evidence) != 2 {
		t.Fatal("duplicate trace not coalesced")
	}
	x.span().End = "1797769440900000000"
	x.in.Exports[2].Data = jsonOf(t, x.trace)
	if _, err := Evaluate(jsonOf(t, x.in)); err == nil {
		t.Fatal("conflicting span not quarantined")
	}
	x = fixture(t)
	other = x.in.Exports[0]
	x.bom.Components[1].Version = new("2")
	other.Data = jsonOf(t, x.bom)
	x.in.Exports = append(x.in.Exports, other)
	if _, err := Evaluate(jsonOf(t, x.in)); err == nil {
		t.Fatal("citation identity reused")
	}
	x.in.Exports[2].ID = "another-inventory"
	if _, err := Evaluate(jsonOf(t, x.in)); err == nil {
		t.Fatal("BOM revision reused")
	}
	x.bom.Version++
	x.in.Exports[2].Data = jsonOf(t, x.bom)
	if project(t, jsonOf(t, x.in)).Summary.Inventory != 12 {
		t.Fatal("distinct BOM revisions were collapsed")
	}
}

func TestIndependentProfilesAndScopeIdentity(t *testing.T) {
	x := fixture(t)
	one := x.in
	one.Exports = one.Exports[:1]
	r := project(t, jsonOf(t, one))
	if r.Summary.Calls != 0 || r.Summary.Dependencies != 5 {
		t.Fatal("inventory became runtime evidence")
	}
	one.Exports = x.in.Exports[1:]
	r = project(t, jsonOf(t, one))
	if r.Summary.Calls != 3 || r.Summary.Inventory != 0 {
		t.Fatal("calls became registrations")
	}
	before := project(t, x.raw(t))
	x.in.Region = "second-region"
	x.bom.Metadata.Properties[1].Value = x.in.Region
	x.trace.Resources[0].Resource.Attributes[1].Value = json.RawMessage(`{"stringValue":"second-region"}`)
	after := project(t, x.raw(t))
	for _, c := range before.Candidates {
		if slices.ContainsFunc(after.Candidates, func(v Candidate) bool { return v.ID == c.ID }) {
			t.Fatal("cross-region candidate identity")
		}
	}
}
