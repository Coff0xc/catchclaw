package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

func perimeterFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "enterprise", "perimeter", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func perimeterPolicy(t *testing.T, replace func([]byte) []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "packets"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "policy.json")
	raw := perimeterFixture(t, "policy")
	if replace != nil {
		raw = replace(raw)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func importPerimeter(t *testing.T, policy, source string, raw []byte) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return runRisk([]string{"import", "--policy", policy, "--source", source, "--region", "eu-demo", "--input", path}, io.Discard, io.Discard)
}

func seedPerimeter(t *testing.T, policy string, sources ...string) {
	t.Helper()
	for _, source := range sources {
		if err := importPerimeter(t, policy, source, perimeterFixture(t, source)); err != nil {
			t.Fatal(err)
		}
	}
}

func perimeterArgs(mode, policy, at string) []string {
	return []string{mode, "--policy", policy, "--region", "eu-demo", "--environment", "prod-sim",
		"--connector", "public-ingress", "--at", "2026-12-20T" + at + "Z"}
}

func discoverPerimeter(t *testing.T, policy, at string, extra ...string) perimeter.Report {
	t.Helper()
	var output bytes.Buffer
	if err := runRisk(append(perimeterArgs("perimeter", policy, at), extra...), &output, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report perimeter.Report
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func requirePerimeterFinding(t *testing.T, report perimeter.Report, id, decision, why string) perimeter.Finding {
	t.Helper()
	for _, f := range report.Findings {
		if f.EndpointID == id {
			if f.Decision != decision || why != "" && !slices.Contains(f.Reasons, why) {
				t.Fatalf("%s got %s %v, want %s %s", id, f.Decision, f.Reasons, decision, why)
			}
			return f
		}
	}
	t.Fatalf("no finding for %s", id)
	return perimeter.Finding{}
}

func TestRiskPerimeterFindsPublicExposureAndWeakAuthentication(t *testing.T) {
	policy := perimeterPolicy(t, nil)
	seedPerimeter(t, policy, "external", "gateway", "assets")
	report := discoverPerimeter(t, policy, "12:01:00")
	if len(report.Findings) != 5 || len(report.Coverage) != 3 {
		t.Fatalf("unexpected perimeter inventory: %+v", report)
	}
	admin := requirePerimeterFinding(t, report, "agent-admin", "confirmed_risk", "unexpected_public_exposure")
	if admin.Asset.OwnerRef != "team-agent-admin" || admin.Asset.DeploymentID != "deployment-agent-admin" || len(admin.Evidence) != 3 {
		t.Fatalf("risk lost ownership or source proof: %+v", admin)
	}
	requirePerimeterFinding(t, report, "support-mcp", "confirmed_risk", "public_authentication_weakened")
	requirePerimeterFinding(t, report, "approved-api", "expected", "")
	requirePerimeterFinding(t, report, "private-mcp", "expected", "")
	requirePerimeterFinding(t, report, "unobserved-mcp", "needs_evidence", "external_endpoint_not_observed")
	if err := importPerimeter(t, policy, "external", perimeterFixture(t, "external")); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(report)
	b, _ := json.Marshal(discoverPerimeter(t, policy, "12:01:00"))
	if !bytes.Equal(a, b) {
		t.Fatal("duplicate delivery changed the report")
	}
}

func TestRiskPerimeterSeparatesScopeAndSourceAuthority(t *testing.T) {
	policy := perimeterPolicy(t, nil)
	seedPerimeter(t, policy, "assets", "gateway")
	for _, pair := range [][2]string{{"example-enterprise", "another-tenant"}, {"eu-demo", "another-region"}, {"public-ingress", "another-connector"}} {
		other := bytes.ReplaceAll(perimeterFixture(t, "external"), []byte(pair[0]), []byte(pair[1]))
		if err := importPerimeter(t, policy, "external", other); err == nil {
			t.Fatalf("an out-of-scope export was admitted: %s", pair[1])
		}
	}
	requirePerimeterFinding(t, discoverPerimeter(t, policy, "12:01:00"), "agent-admin", "needs_evidence", "external_not_observed")
	shared := perimeterPolicy(t, func(raw []byte) []byte {
		return bytes.ReplaceAll(raw, []byte("external-assurance"), []byte("PLATFORM-TEAM"))
	})
	seedPerimeter(t, shared, "assets", "gateway", "external")
	requirePerimeterFinding(t, discoverPerimeter(t, shared, "12:01:00"), "agent-admin", "needs_evidence", "sources_not_independent")
}

func TestRiskPerimeterHistoricalCoverageAndBindingReuse(t *testing.T) {
	policy := perimeterPolicy(t, nil)
	seedPerimeter(t, policy, "assets", "gateway")
	late := bytes.Replace(perimeterFixture(t, "external"), []byte(`"ended_at": "2026-12-20T12:00:00Z"`), []byte(`"ended_at": "2026-12-20T12:05:00Z"`), 1)
	if err := importPerimeter(t, policy, "external", late); err != nil {
		t.Fatal(err)
	}
	requirePerimeterFinding(t, discoverPerimeter(t, policy, "12:01:00"), "agent-admin", "needs_evidence", "external_not_observed")
	known := []string{"--known-at", "2026-12-20T12:05:00Z"}
	requirePerimeterFinding(t, discoverPerimeter(t, policy, "12:01:00", known...), "agent-admin", "confirmed_risk", "unexpected_public_exposure")
	requirePerimeterFinding(t, discoverPerimeter(t, policy, "12:10:00", "--max-age", "1m", "--endpoint", "agent-admin"),
		"agent-admin", "needs_evidence", "asset_stale_snapshot")
	reuse := strings.NewReplacer("initial-assets", "next-assets", "12:00:00Z", "12:10:00Z", "agent-admin-binding-v1", "agent-admin-binding-v2").Replace(string(perimeterFixture(t, "assets")))
	if err := importPerimeter(t, policy, "assets", []byte(reuse)); err != nil {
		t.Fatal(err)
	}
	f := requirePerimeterFinding(t, discoverPerimeter(t, policy, "12:11:00"), "agent-admin", "needs_evidence", "external_binding_mismatch")
	if len(f.Evidence) != 1 || f.External != nil || f.Gateway != nil {
		t.Fatalf("old binding's data was attributed to a reused route: %+v", f)
	}
	partial := strings.NewReplacer("initial-external", "partial-external", "12:00:00Z", "12:12:00Z", `"total": 1`, `"total": 2`).Replace(string(perimeterFixture(t, "external")))
	if err := importPerimeter(t, policy, "external", []byte(partial)); err != nil {
		t.Fatal(err)
	}
	requirePerimeterFinding(t, discoverPerimeter(t, policy, "12:13:00"), "agent-admin", "needs_evidence", "external_incomplete_snapshot")
}
