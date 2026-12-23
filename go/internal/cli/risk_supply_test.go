package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

func supplyFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "enterprise", "supply", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func supplyPolicy(t *testing.T, raw []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "packets"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func addSupplyFixture(t *testing.T, policy, source string, raw []byte) {
	t.Helper()
	if err := importPerimeter(t, policy, source, raw); err != nil {
		t.Fatal(err)
	}
}

func supplyArgs(command, policy, cutoff string) []string {
	return []string{command, "--policy", policy, "--region", "eu-demo", "--environment", "prod-sim", "--connector", "dependency-inventory", "--at", "2026-12-20T" + cutoff + "Z"}
}

func supplyReport(t *testing.T, policy string, extra ...string) supply.Report {
	t.Helper()
	var buf bytes.Buffer
	if err := runRisk(append(supplyArgs("supply", policy, "12:05:00"), extra...), &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	var got supply.Report
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func supplyFinding(t *testing.T, report supply.Report, deployment, decision, reason string) supply.Finding {
	t.Helper()
	for _, f := range report.Findings {
		if f.DeploymentID == deployment {
			if f.Decision != decision || f.Reason != reason {
				t.Fatalf("%s got %s/%s, want %s/%s", deployment, f.Decision, f.Reason, decision, reason)
			}
			return f
		}
	}
	t.Fatalf("no finding for %s", deployment)
	return supply.Finding{}
}

func TestRiskSupplyFindsAffectedDeployments(t *testing.T) {
	policy := supplyPolicy(t, supplyFixture(t, "policy"))
	for _, role := range []string{"advisory", "runtime", "inventory"} {
		addSupplyFixture(t, policy, role, supplyFixture(t, role))
	}
	got := supplyReport(t, policy)
	if len(got.Findings) != 8 {
		t.Fatalf("expected eight scoped slots, got %d", len(got.Findings))
	}
	for _, id := range []string{"model-live", "mcp-live", "mcp-secondary", "plugin-live"} {
		f := supplyFinding(t, got, id, "affected", "vendor_version_statement")
		if len(f.Evidence) != 3 || f.Dependency.OwnerRef != "owner-"+id {
			t.Fatalf("missing provenance for %s: %+v", id, f)
		}
	}
	supplyFinding(t, got, "mcp-unknown", "needs_evidence", "deployed_version_unknown")
	supplyFinding(t, got, "plugin-unlisted", "needs_evidence", "version_not_covered_by_advisory")
	supplyFinding(t, got, "plugin-other", "needs_evidence", "vendor_record_missing")
	supplyFinding(t, got, "plugin-clean", "fixed", "vendor_version_statement")
	addSupplyFixture(t, policy, "runtime", supplyFixture(t, "runtime"))
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(supplyReport(t, policy))
	if !bytes.Equal(a, b) {
		t.Fatal("reimport changed the report")
	}
}

func TestRiskSupplySeparatesScopeAndLateVendorEvidence(t *testing.T) {
	policy := supplyPolicy(t, supplyFixture(t, "policy"))
	addSupplyFixture(t, policy, "inventory", supplyFixture(t, "inventory"))
	foreign := bytes.ReplaceAll(supplyFixture(t, "runtime"), []byte("example-enterprise"), []byte("other-tenant"))
	if err := importPerimeter(t, policy, "runtime", foreign); err == nil {
		t.Fatal("cross-tenant runtime was accepted")
	}
	wrongOrigin := bytes.Replace(supplyFixture(t, "runtime"), []byte("registry-a"), []byte("other-origin"), 1)
	addSupplyFixture(t, policy, "runtime", wrongOrigin)
	late := bytes.Replace(supplyFixture(t, "advisory"), []byte(`"ended_at": "2026-12-20T12:00:00Z"`), []byte(`"ended_at": "2026-12-20T12:06:00Z"`), 1)
	addSupplyFixture(t, policy, "advisory", late)
	supplyFinding(t, supplyReport(t, policy), "mcp-live", "needs_evidence", "vendor_not_observed")
	after := supplyReport(t, policy, "--known-at", "2026-12-20T12:06:00Z")
	supplyFinding(t, after, "model-live", "needs_evidence", "deployed_identity_mismatch")
	supplyFinding(t, after, "mcp-live", "affected", "vendor_version_statement")
	partial := strings.NewReplacer("initial-advisory", "partial-advisory", "12:00:00Z", "12:04:00Z", `"total": 1`, `"total": 2`).Replace(string(supplyFixture(t, "advisory")))
	addSupplyFixture(t, policy, "advisory", []byte(partial))
	supplyFinding(t, supplyReport(t, policy, "--known-at", "2026-12-20T12:06:00Z"), "mcp-live", "needs_evidence", "vendor_incomplete_snapshot")
}
