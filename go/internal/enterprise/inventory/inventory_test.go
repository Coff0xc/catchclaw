package inventory_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var baseTime = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
var crm = ingest.Scope{Environment: "prod-sim", Connector: "crm-shared"}

func directory(t *testing.T, tenant, source, batch string, scope ingest.Scope, ended time.Time, pageTotal int, records ...map[string]any) ingest.Batch {
	t.Helper()
	reg := ingest.Source{ID: source, Schema: ingest.DirectorySchema, Scope: scope}
	policy := ingest.Policy{Schema: ingest.PolicySchema, TenantID: tenant, Region: "eu-demo", Purpose: "risk_assessment", DataClass: "synthetic", Sources: []ingest.Source{reg}}
	route, err := policy.Authorize(source, "eu-demo")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"schema": ingest.DirectorySchema, "tenant_id": tenant, "region": "eu-demo", "source_id": source, "scope": scope,
		"batch_id": batch, "source_revision": batch, "data_class": "synthetic", "mode": "full", "ended_at": ended,
		"page": ingest.Page{Number: 1, Total: pageTotal}, "records": records,
	})
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := ingest.Normalize(route, raw, ended)
	if err != nil {
		t.Fatal(err)
	}
	return normalized
}

func fact(id, owner string, at time.Time) map[string]any {
	return map[string]any{"deployment_id": id, "asset_ref": "agent:shared", "owner_ref": owner, "release": "r17", "observed_at": at}
}

func TestInventoryHistoryOwnerDepartureAndTenantIsolation(t *testing.T) {
	scope := ingest.Source{ID: "directory", Schema: ingest.DirectorySchema, Scope: crm}
	before := fact("support", "person:oncall", baseTime)
	before["trusted_aliases"] = []string{"workload:support", "support-blue"}
	after := fact("support", "person:oncall", baseTime.Add(time.Hour))
	after["owner_status"] = "departed"
	after["trusted_aliases"] = []string{"workload:support"}
	after["valid_to"] = baseTime.Add(2 * time.Hour)
	other := fact("support", "person:other", baseTime)
	otherEnv := ingest.Scope{Environment: "test", Connector: crm.Connector}
	batches := []ingest.Batch{
		directory(t, "tenant-a", "directory", "before", crm, baseTime.Add(time.Minute), 1, before),
		directory(t, "tenant-a", "directory", "after", crm, baseTime.Add(time.Hour+time.Minute), 1, after),
		directory(t, "tenant-b", "directory", "before", crm, baseTime.Add(time.Minute), 1, other),
		directory(t, "tenant-a", "directory", "before", otherEnv, baseTime.Add(time.Minute), 1, other),
	}
	query := inventory.Query{TenantID: "tenant-a", Region: "eu-demo", Scope: crm, At: baseTime.Add(2 * time.Minute)}
	take := func(q inventory.Query) inventory.Snapshot {
		t.Helper()
		s, err := inventory.At(q, []ingest.Source{scope}, batches)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	historical := take(query)
	if len(historical.Deployments) != 1 || historical.Deployments[0].OwnerRef != "person:oncall" || len(historical.Resolve("support-blue")) != 1 {
		t.Fatalf("incorrect historical directory: %+v", historical)
	}
	query.At = baseTime.Add(70 * time.Minute)
	current := take(query)
	if len(current.Deployments) != 1 || current.Deployments[0].Key != historical.Deployments[0].Key ||
		current.Deployments[0].Ownership != "unclaimed" || current.Deployments[0].OwnerRef != "" || len(current.Resolve("support-blue")) != 0 {
		t.Fatalf("retained departed owner or replaced stable identity: %+v", current)
	}
	query.TenantID = "tenant-b"
	foreign := take(query)
	if len(foreign.Deployments) != 1 || current.Deployments[0].Key == foreign.Deployments[0].Key ||
		current.Deployments[0].AssetID == foreign.Deployments[0].AssetID {
		t.Fatalf("joined tenants: %+v", foreign)
	}
	query.TenantID = "tenant-a"
	query.At = baseTime.Add(2 * time.Hour)
	if retired := take(query); len(retired.Deployments) != 0 {
		t.Fatalf("retired deployment remained active: %+v", retired)
	}
	overlay := historical.AcceptanceOverlay()
	subject, err := overlay.Apply(nil)
	if err != nil || len(subject.Components) != 1 || len(subject.Approvals) != 0 || len(overlay.Producers) != 0 ||
		subject.Components[0].Properties["owner_ref"] != "person:oncall" {
		t.Fatalf("invalid projection: %v, %v", overlay, err)
	}
	compileSchema(t, historical)
}

func TestInventoryCoverageAndAliasConflicts(t *testing.T) {
	names := []string{"directory", "directory-dr"}
	var sources []ingest.Source
	for _, name := range names {
		sources = append(sources, ingest.Source{ID: name, Schema: ingest.DirectorySchema, Scope: crm})
	}
	a, b := fact("support", "team:ops", baseTime), fact("analytics", "team:ops", baseTime)
	a["trusted_aliases"] = []string{"runtime:shared"}
	b["trusted_aliases"] = []string{"runtime:shared"}
	complete := directory(t, "tenant-a", "directory", "full", crm, baseTime.Add(time.Minute), 1, a, b)
	query := inventory.Query{TenantID: "tenant-a", Region: "eu-demo", Scope: crm, At: baseTime.Add(2 * time.Minute)}
	s, err := inventory.At(query, sources, []ingest.Batch{complete})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Coverage) != 2 || s.Coverage[0].Denominator == nil || *s.Coverage[0].Denominator != 2 ||
		s.Coverage[1].State != "not_connected" || s.Coverage[1].Denominator != nil ||
		len(s.Resolve("runtime:shared")) != 2 || len(s.AliasConflicts) != 1 {
		t.Fatalf("coverage and alias conflicts were conflated: %+v", s)
	}
	if s.Deployments[0].AssetID != s.Deployments[1].AssetID || s.Deployments[0].Key == s.Deployments[1].Key {
		t.Fatal("logical asset and deployment identity were conflated")
	}
	partial := directory(t, "tenant-a", "directory", "partial", crm, baseTime.Add(2*time.Minute), 2, a)
	s, err = inventory.At(query, sources, []ingest.Batch{partial, complete})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Deployments) != 2 || s.Coverage[0].State != "partial" || s.Coverage[0].Denominator != nil {
		t.Fatalf("partial page inferred coverage or deletion: %+v", s)
	}
}

type localOnly struct{}

func (localOnly) Load(uri string) (any, error) { return nil, fmt.Errorf("no local schema for %q", uri) }

func compileSchema(t *testing.T, s inventory.Snapshot) {
	t.Helper()
	filename := "asset-snapshot-v1.schema.json"
	schema, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "schemas", filename))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jsonschema.UnmarshalJSON(bytes.NewReader(schema))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(localOnly{})
	compiler.AssertFormat()
	uri := "https://catchclaw.dev/schemas/" + filename
	if err := compiler.AddResource(uri, parsed); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile(uri)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := compiled.Validate(obj); err != nil {
		t.Fatal(err)
	}
}
