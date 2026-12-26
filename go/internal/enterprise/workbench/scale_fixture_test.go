package workbench

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

const scaleHistory = 3

var scaleSizes = []int{10, 100, 500}

func scaleJSON(t testing.TB, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Use real registered source adapters with fixed, synthetic export windows.
// IDs are opaque references. Nothing in this fixture is a network target.
func scaleReport(t testing.TB, count, round int, tenant string) Artifact {
	t.Helper()
	scope := ingest.Scope{Environment: "prod-sim", Connector: "public-ingress"}
	policy := ingest.Policy{Schema: ingest.PolicySchema, TenantID: tenant, Region: "eu-demo",
		Purpose: "risk_assessment", DataClass: "synthetic", OutputDir: "unused",
		Sources: []ingest.Source{
			{ID: "assets", Schema: ingest.IngressAssetsSchema, Scope: scope, AuthorityRef: "asset-team"},
			{ID: "gateway", Schema: ingest.IngressGatewaySchema, Scope: scope, AuthorityRef: "platform-team"},
			{ID: "external", Schema: ingest.IngressObserverSchema, Scope: scope, AuthorityRef: "external-assurance"},
		},
	}
	at := time.Date(2026, 12, 20, 12, round, 0, 0, time.UTC)
	var batches []ingest.Batch
	for _, src := range policy.Sources {
		route, err := policy.Authorize(src.ID, policy.Region)
		if err != nil {
			t.Fatal(err)
		}
		var rows []map[string]any
		for i := range count {
			key := fmt.Sprintf("%04d", i)
			r := map[string]any{"event_id": fmt.Sprintf("%s-%d-%s", src.ID, round, key), "observed_at": at,
				"endpoint_id": "scale-" + key, "binding_id": "binding-" + key, "route_ref": "route-" + key}
			switch src.Schema {
			case ingest.IngressAssetsSchema:
				r["protocol"] = []string{"agent_api", "mcp"}[i%2]
				r["deployment_id"] = "deployment-" + key
				r["asset_ref"] = "asset-" + key
				r["owner_ref"] = fmt.Sprintf("scale-team-%d", i%5)
				r["expected_visibility"] = "private"
			case ingest.IngressGatewaySchema:
				r["effective_revision"] = fmt.Sprintf("gateway-v%d", round)
				r["visibility"] = "private"
				r["authentication"] = "required"
			case ingest.IngressObserverSchema:
				switch i % 10 {
				case 0, 1, 2, 3:
					r["visibility"], r["authentication"] = "public", "required"
				case 4, 5:
					continue // No independent observation, even though a gateway exists.
				default:
					r["visibility"], r["authentication"] = "private", "unknown"
				}
			}
			rows = append(rows, r)
		}
		raw := scaleJSON(t, map[string]any{
			"schema": src.Schema, "tenant_id": policy.TenantID, "region": policy.Region,
			"source_id": src.ID, "scope": scope, "data_class": policy.DataClass, "mode": "full",
			"batch_id":        fmt.Sprintf("batch-%d-%d-%s", count, round, src.ID),
			"source_revision": fmt.Sprintf("window-%d", round), "started_at": at, "ended_at": at,
			"page": ingest.Page{Number: 1, Total: 1}, "records": rows,
		})
		batch, err := ingest.Normalize(route, raw, at)
		if err != nil {
			t.Fatal(err)
		}
		batches = append(batches, batch)
	}
	report, err := perimeter.Discover(perimeter.Query{Query: inventory.Query{TenantID: tenant, Region: policy.Region, Scope: scope, At: at},
		KnownAt: at, MaxAge: time.Hour}, policy, batches)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != count || !validIngress(report) {
		t.Fatalf("invalid discovery for %d deployments", count)
	}
	for i, f := range report.Findings {
		want := "expected"
		switch i % 10 {
		case 0, 1, 2, 3:
			want = "confirmed_risk"
		case 4, 5:
			want = "needs_evidence"
		}
		if f.EndpointID != fmt.Sprintf("scale-%04d", i) || f.Asset == nil || f.Asset.BindingID != fmt.Sprintf("binding-%04d", i) ||
			f.Asset.DeploymentID != fmt.Sprintf("deployment-%04d", i) || f.Asset.OwnerRef != fmt.Sprintf("scale-team-%d", i%5) || f.Decision != want {
			t.Fatalf("unexpected discovery at %d: %s %s", i, f.EndpointID, f.Decision)
		}
	}
	return Artifact{Filename: fmt.Sprintf("report-%02d.json", round), Raw: scaleJSON(t, report)}
}

func scaleFiles(t testing.TB, count int) []Artifact {
	t.Helper()
	var files []Artifact
	total := 0
	for i := range scaleHistory {
		a := scaleReport(t, count, i+1, "example-enterprise")
		total += len(a.Raw)
		if len(a.Raw) > ingest.MaxInputBytes || total > maxTotal || len(files) >= maxReports {
			t.Fatal("fixture exceeds workspace limits")
		}
		files = append(files, a)
	}
	return files
}

// Export only on request, to a new single directory below the repository.
// Ordinary CI tests generate their copies in memory and never read this path.
func TestWorkbenchScaleExport(t *testing.T) {
	name := os.Getenv("CATCHCLAW_WORKBENCH_EXPORT")
	if name == "" {
		t.Skip("set CATCHCLAW_WORKBENCH_EXPORT to a new directory name")
	}
	if !ingest.EvidenceReference(name) || strings.ContainsAny(name, ".:") {
		t.Fatal("choose a new portable directory name without path components")
	}
	root := filepath.Join("..", "..", "..", "..", name)
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, count := range scaleSizes {
		dir := filepath.Join(root, strconv.Itoa(count))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		m := manifest{Schema: schema, Mode: "synthetic"}
		for _, file := range scaleFiles(t, count) {
			if err := os.WriteFile(filepath.Join(dir, file.Filename), file.Raw, 0o600); err != nil {
				t.Fatal(err)
			}
			m.Reports = append(m.Reports, file.Filename)
			t.Logf("%s/%s bytes=%d", dir, file.Filename, len(file.Raw))
		}
		if err := os.WriteFile(filepath.Join(dir, "workspace.json"), scaleJSON(t, m), 0o600); err != nil {
			t.Fatal(err)
		}
		w, err := Load(dir)
		if err != nil || len(w.Cases) != count {
			t.Fatalf("workspace %s: %v (%d cases)", dir, err, len(w.Cases))
		}
	}
}
