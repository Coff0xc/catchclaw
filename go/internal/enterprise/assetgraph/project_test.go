package assetgraph_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var received = time.Date(2026, 12, 27, 11, 10, 0, 0, time.UTC)

type object = map[string]any

func policy() ingest.Policy {
	return ingest.Policy{Schema: ingest.PolicySchema, TenantID: "synthetic-tenant", Region: "eu-west", Purpose: ingest.RuntimePurpose,
		DataClass: "synthetic", OutputDir: ".", Sources: []ingest.Source{{ID: "registered-assets", Schema: ingest.AssetInventorySchema,
			Scope: ingest.Scope{Environment: "test", Connector: "inventory"}, AuthorityRef: "inventory-owner"}}}
}

func assetRecord(id, kind, class, lifecycle string) object {
	return object{"event_id": "event-" + id, "observed_at": received.Add(-time.Hour), "native_id": id, "kind": kind,
		"classification": class, "lifecycle": lifecycle}
}

func export(p ingest.Policy, records []object) object {
	source := p.Sources[0]
	return object{"schema": source.Schema, "tenant_id": p.TenantID, "region": p.Region, "source_id": source.ID,
		"scope": source.Scope, "data_class": p.DataClass, "batch_id": "batch-1", "source_revision": "revision-1", "mode": "full",
		"page": ingest.Page{Number: 1, Total: 1}, "started_at": received.Add(-time.Minute), "ended_at": received.Add(-time.Second), "records": records}
}

func encode(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func normalize(t *testing.T, p ingest.Policy, body object) ingest.Batch {
	t.Helper()
	route, err := p.AuthorizeRuntime(p.Sources[0].ID, p.Region)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ingest.NormalizeRuntime(route, encode(t, body), received)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func project(t *testing.T, b ingest.Batch) []assetgraph.Asset {
	t.Helper()
	assets, err := assetgraph.ProjectBatch(b)
	if err != nil {
		t.Fatal(err)
	}
	return assets
}

func TestInventoryKindEvidenceAndMissingness(t *testing.T) {
	p := policy()
	cases := []struct{ id, kind, claim, expected, reason string }{
		{"a", "agent", "ai", "ai", "kind_ai_component"},
		{"b", "agent_platform", "unknown", "ai", "kind_ai_component"},
		{"c", "model_endpoint", "non_ai", "conflicting", "classification_conflict"},
		{"d", "mcp_server", "supporting", "supporting", "kind_ai_support"},
		{"e", "agent_plugin", "ai", "conflicting", "classification_conflict"},
		{"f", "plugin", "ai", "unknown", "insufficient_kind_evidence"},
		{"g", "service", "non_ai", "unknown", "insufficient_kind_evidence"},
		{"h", "unknown", "unknown", "unknown", "insufficient_kind_evidence"},
		{"i", "non_ai_application", "non_ai", "non_ai", "kind_non_ai_application"},
		{"j", "non_ai_application", "ai", "conflicting", "classification_conflict"},
		{"k", "agent_gateway", "supporting", "supporting", "kind_ai_support"},
		{"l", "gateway", "supporting", "unknown", "insufficient_kind_evidence"},
	}
	records := make([]object, 0, len(cases))
	for _, c := range cases {
		row := assetRecord(c.id, c.kind, c.claim, "unknown")
		switch c.id {
		case "a":
			row["owner_ref"], row["version"], row["lifecycle"] = "owner-01", "2.1.0+build.7", "active"
		case "b":
			row["lifecycle"] = "retired"
		}
		records = append(records, row)
	}
	b := normalize(t, p, export(p, records))
	assets := project(t, b)
	if len(assets) != len(cases) {
		t.Fatal("projection did not cover all registered observations")
	}
	byID := make(map[string]assetgraph.Asset)
	for _, a := range assets {
		byID[a.NativeID] = a
		if !evidence.IsHash(a.AssetID) || !evidence.IsHash(a.ObservationID) || a.SourceRunID != b.Run.RunID || a.Scope != b.Run.Scope ||
			a.Trust != "reported" || !a.ObservedAt.Equal(received.Add(-time.Hour)) || !a.ReceivedAt.Equal(received) || a.Revision != "revision-1" {
			t.Fatal("provenance, stable identity or knowledge time was lost")
		}
	}
	for _, c := range cases {
		a := byID[c.id]
		if a.NativeID == "" || a.Kind != c.kind || a.ReportedClassification != c.claim || a.Classification != c.expected || a.Reason != c.reason {
			t.Fatalf("classification mismatch for fixture %s: %+v", c.id, a)
		}
	}
	if a := byID["a"]; a.OwnerRef != "owner-01" || a.OwnerStatus != "reported" || a.Version != "2.1.0+build.7" || a.Lifecycle != "active" {
		t.Fatal("reported ownership, version or lifecycle missing")
	}
	if a := byID["b"]; a.OwnerRef != "" || a.OwnerStatus != "unknown" || a.Version != "" || a.Lifecycle != "retired" {
		t.Fatal("retirement or missing ownership/version was inferred incorrectly")
	}
	if !evidence.IsHash(assetgraph.ClassificationRuleDigest()) || assetgraph.ClassificationRuleVersion == "" {
		t.Fatal("missing classification profile identity")
	}
	digest := assetgraph.ClassificationRuleDigest()
	profile := ingest.AssetKindClasses()
	profile["agent"] = "non_ai"
	if assetgraph.ClassificationRuleDigest() != digest {
		t.Fatal("caller modified live classification profile")
	}
}

func TestExactAssetIdentityAndHistory(t *testing.T) {
	p := policy()
	row := assetRecord("same-native", "agent", "ai", "active")
	first := project(t, normalize(t, p, export(p, []object{row})))[0]
	row["classification"], row["lifecycle"], row["version"] = "unknown", "retired", "v2"
	updated := export(p, []object{row})
	updated["batch_id"], updated["source_revision"] = "batch-2", "revision-2"
	second := project(t, normalize(t, p, updated))[0]
	if first.AssetID != second.AssetID || first.ObservationID == second.ObservationID || second.Lifecycle != "retired" {
		t.Fatal("asset identity changed across revisions or lost retirement evidence")
	}
	for name, edit := range map[string]func(*ingest.Policy){
		"tenant":      func(p *ingest.Policy) { p.TenantID = "other-tenant" },
		"region":      func(p *ingest.Policy) { p.Region = "other-region" },
		"source":      func(p *ingest.Policy) { p.Sources[0].ID = "other-source" },
		"environment": func(p *ingest.Policy) { p.Sources[0].Scope.Environment = "production" },
		"connector":   func(p *ingest.Policy) { p.Sources[0].Scope.Connector = "another-directory" },
	} {
		t.Run(name, func(t *testing.T) {
			other := policy()
			edit(&other)
			a := project(t, normalize(t, other, export(other, []object{row})))[0]
			if a.AssetID == first.AssetID {
				t.Fatal("distinct registration merged by native identifier")
			}
		})
	}
	otherRow := assetRecord("SAME-native", "agent", "ai", "active")
	a := project(t, normalize(t, p, export(p, []object{otherRow})))[0]
	if a.AssetID == first.AssetID {
		t.Fatal("distinct case-sensitive native IDs merged")
	}
	multi := assetRecord("same-native", "model", "ai", "active")
	multi["event_id"] = "additional-event"
	assets := project(t, normalize(t, p, export(p, []object{row, multi})))
	if len(assets) != 2 || assets[0].AssetID != assets[1].AssetID || assets[0].ObservationID == assets[1].ObservationID {
		t.Fatal("independent observations of a single asset collapsed")
	}
	if empty := project(t, normalize(t, p, export(p, []object{}))); len(empty) != 0 {
		t.Fatal("empty source synthesized an asset or retirement")
	}
}

func TestLegacyDirectoryProjection(t *testing.T) {
	p := policy()
	p.Sources[0].Schema = ingest.DirectorySchema
	p.Sources[0].AuthorityRef = "" // This source was valid before typed inventory.
	rows := []object{
		{"event_id": "directory-1", "observed_at": received.Add(-time.Minute), "deployment_id": "deployment-a", "asset_ref": "shared-name",
			"trusted_aliases": []string{"another-name"}, "owner_ref": "owner-1", "owner_status": "departed", "release": "old-release", "valid_to": received},
		{"event_id": "directory-2", "observed_at": received.Add(-time.Minute), "deployment_id": "deployment-b", "asset_ref": "shared-name",
			"trusted_aliases": []string{"another-name"}},
	}
	b := normalize(t, p, export(p, rows))
	assets := project(t, b)
	if len(assets) != 2 || assets[0].AssetID == assets[1].AssetID {
		t.Fatal("legacy deployments were merged on names or aliases")
	}
	for _, a := range assets {
		if a.Kind != "agent_deployment" || a.Classification != "ai" || a.ReportedClassification != "unknown" || a.Reason != "legacy_agent_deployment" || a.Lifecycle != "unknown" {
			t.Fatal("legacy directory acquired inferred lifecycle or lost classification basis")
		}
		if a.NativeID == "deployment-a" && (a.OwnerRef != "owner-1" || a.OwnerStatus != "departed" || a.Version != "old-release") {
			t.Fatal("legacy ownership or release lost")
		}
		if data := string(encode(t, a)); strings.Contains(data, "shared-name") || strings.Contains(data, "another-name") {
			t.Fatal("legacy alias or asset name escaped")
		}
	}
	// Pre-runtime synthetic directories without event/time metadata still
	// preserve their content-addressed identity and missing time.
	p.Purpose = "risk_assessment"
	delete(rows[1], "event_id")
	delete(rows[1], "observed_at")
	route, err := p.Authorize(p.Sources[0].ID, p.Region)
	if err != nil {
		t.Fatal(err)
	}
	older, err := ingest.Normalize(route, encode(t, export(p, rows[1:])), received)
	if err != nil {
		t.Fatal(err)
	}
	old := project(t, older)[0]
	if !old.ObservedAt.IsZero() || old.NativeID != "deployment-b" || old.Lifecycle != "unknown" {
		t.Fatal("legacy missing timestamp was invented")
	}
}

func TestProjectNormalizedBoundaries(t *testing.T) {
	p := policy()
	build := func() ingest.Batch {
		return normalize(t, p, export(p, []object{assetRecord("a", "agent", "ai", "active")}))
	}
	for name, alter := range map[string]func(*ingest.Batch){
		"foreign scope":       func(b *ingest.Batch) { b.Observations[0].Scope.Connector = "other" },
		"wrong run":           func(b *ingest.Batch) { b.Observations[0].SourceRunID = evidence.HashBytes([]byte("other-run")) },
		"unreported":          func(b *ingest.Batch) { b.Observations[0].Lineage.Trust = "verified" },
		"unknown record kind": func(b *ingest.Batch) { b.Observations[0].Kind = "deployment" },
		"unknown fact": func(b *ingest.Batch) {
			b.Observations[0].Facts = []byte(`{"native_id":"a","kind":"agent","classification":"ai","lifecycle":"active","secret":"PRIVATE-FIXTURE"}`)
		},
		"optional null": func(b *ingest.Batch) {
			b.Observations[0].Facts = []byte(`{"native_id":"a","kind":"agent","classification":"ai","lifecycle":"active","owner_ref":null}`)
		},
		"duplicate ID": func(b *ingest.Batch) { b.Observations = append(b.Observations, b.Observations[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			b := build()
			alter(&b)
			assets, err := assetgraph.ProjectBatch(b)
			if !errors.Is(err, assetgraph.ErrInvalidObservation) || assets != nil || strings.Contains(err.Error(), "PRIVATE-FIXTURE") {
				t.Fatal("untrusted batch facts were projected or echoed")
			}
		})
	}
	b := build()
	b.Run.Completeness = "partial"
	if assets, err := assetgraph.ProjectBatch(b); assets != nil || !errors.Is(err, assetgraph.ErrInvalidBatch) {
		t.Fatal("incomplete typed inventory accepted")
	}
	b.Run.Format = ingest.TasksSchema
	if assets, err := assetgraph.ProjectBatch(b); len(assets) != 0 || err != nil {
		t.Fatal("unrelated format contributed assets")
	}
}

type localSchemaOnly struct{}

func (localSchemaOnly) Load(string) (any, error) { return nil, errors.New("unregistered local schema") }

func TestPublishedAssetContract(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	read := func(parts ...string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(append([]string{root}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	contract := read("schemas", "ai-asset-inventory-export-v1.schema.json")
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(contract))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	compiler.UseLoader(localSchemaOnly{})
	const schemaURL = "https://catchclaw.dev/schemas/ai-asset-inventory-export-v1.schema.json"
	if err := compiler.AddResource(schemaURL, doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(schemaURL)
	if err != nil {
		t.Fatal(err)
	}
	var enumerated struct {
		Defs struct {
			Asset struct {
				Properties struct {
					Kind struct {
						Enum []string `json:"enum"`
					} `json:"kind"`
				} `json:"properties"`
			} `json:"asset"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(contract, &enumerated); err != nil {
		t.Fatal(err)
	}
	classes := ingest.AssetKindClasses()
	for _, kind := range enumerated.Defs.Asset.Properties.Kind.Enum {
		if _, ok := classes[kind]; !ok {
			t.Fatal("published schema contains unmapped or duplicated kind")
		}
		delete(classes, kind)
	}
	if len(classes) != 0 {
		t.Fatal("published schema misses supported kinds")
	}
	policyRaw := read("examples", "enterprise", "live-assets", "policy.json")
	inputRaw := read("examples", "enterprise", "live-assets", "inventory.json")
	input, err := jsonschema.UnmarshalJSON(bytes.NewReader(inputRaw))
	if err != nil || schema.Validate(input) != nil {
		t.Fatal("published inventory violates its structural contract")
	}
	p, err := ingest.ParsePolicy(policyRaw)
	if err != nil {
		t.Fatal(err)
	}
	route, err := p.AuthorizeRuntime(p.Sources[0].ID, p.Region)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := ingest.NormalizeRuntime(route, inputRaw, received)
	if err != nil {
		t.Fatal(err)
	}
	assets := project(t, batch)
	actual := make(map[string]string)
	for _, a := range assets {
		actual[a.NativeID] = a.Classification
	}
	for id, expected := range map[string]string{"orders-agent": "ai", "tools-catalog": "supporting", "generic-service": "unknown",
		"legacy-model": "conflicting", "accounting-application": "non_ai"} {
		if actual[id] != expected {
			t.Fatalf("published sample classification %s differs", id)
		}
	}
}
