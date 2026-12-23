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

func seedSupply(t *testing.T, policyRaw []byte) string {
	t.Helper()
	policy := supplyPolicy(t, policyRaw)
	for _, role := range []string{"inventory", "runtime", "advisory"} {
		addSupplyFixture(t, policy, role, supplyFixture(t, role))
	}
	return policy
}

func verifySupply(t *testing.T, policy, deployment, advisory string, extra ...string) supply.Verification {
	t.Helper()
	path := filepath.Join(t.TempDir(), "change.json")
	if err := os.WriteFile(path, supplyFixture(t, "change-"+deployment), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append(supplyArgs("supply-verify", policy, "12:21:00"), "--deployment", deployment, "--dependency", "primary", "--advisory", advisory,
		"--before-at", "2026-12-20T12:05:00Z", "--change", path)
	var buf bytes.Buffer
	if err := runRisk(append(args, extra...), &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report supply.Verification
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func TestRiskSupplyVerifyThreeDependencyTypesAndRecurrence(t *testing.T) {
	policy := seedSupply(t, supplyFixture(t, "policy"))
	addSupplyFixture(t, policy, "runtime", supplyFixture(t, "runtime-upgraded"))
	addSupplyFixture(t, policy, "business", supplyFixture(t, "business-upgraded"))
	for _, target := range [][2]string{{"model-live", "DEMO-MODEL-01"}, {"mcp-live", "DEMO-MCP-01"}, {"plugin-live", "DEMO-PLUGIN-01"}} {
		r := verifySupply(t, policy, target[0], target[1])
		if r.Decision != "ready_to_close" || !r.CloseRecommended || r.Business.Evidence == nil {
			t.Fatalf("fix did not verify for %s: %+v", target[0], r)
		}
	}
	supplyFinding(t, supplyReport(t, policy, "--at", "2026-12-20T12:21:00Z"), "mcp-secondary", "affected", "vendor_version_statement")
	before := verifySupply(t, policy, "mcp-live", "DEMO-MCP-01")
	addSupplyFixture(t, policy, "runtime", supplyFixture(t, "runtime-rollback"))
	after := verifySupply(t, policy, "mcp-live", "DEMO-MCP-01", "--follow-at", "2026-12-20T12:31:00Z")
	if after.Decision != "reopened" || after.CloseRecommended || after.CaseID != before.CaseID || after.FollowUp == nil {
		t.Fatalf("rollback did not reopen the same case: %+v", after)
	}
	supplyFinding(t, *after.FollowUp, "mcp-live", "affected", "vendor_version_statement")
	a, _ := json.Marshal([]supply.Report{before.Baseline, before.Readback})
	b, _ := json.Marshal([]supply.Report{after.Baseline, after.Readback})
	if !bytes.Equal(a, b) {
		t.Fatal("recurrence changed historical findings")
	}
}

func TestRiskSupplyVerifyRejectsWeakOrFailedEvidence(t *testing.T) {
	for _, tt := range []struct {
		name, target, from, to, decision, reason string
	}{
		{"runtime still affected", "runtime", "r2026.12", "r2026.11", "failed", "deployment_still_affected"},
		{"runtime not refreshed", "omit-runtime", "", "", "needs_evidence", "fresh_bound_runtime_missing"},
		{"opaque release unknown", "runtime", `"resolved_version": "r2026.12"`, `"resolved_version": ""`, "needs_evidence", "effective_version_or_revision_mismatch"},
		{"wrong runtime revision", "runtime", "runtime-upgraded", "runtime-other", "needs_evidence", "effective_version_or_revision_mismatch"},
		{"no vendor statement of fix", "advisory", `"state": "fixed"`, `"state": "unaffected"`, "needs_evidence", "vendor_fix_not_confirmed"},
		{"failed business result", "business", `"outcome": "passed"`, `"outcome": "failed"`, "failed", "business_regression"},
		{"wrong business version", "business", "r2026.12", "r2026.10", "needs_evidence", "business_result_not_confirmed"},
		{"missing business", "omit-business", "", "", "needs_evidence", "business_result_not_confirmed"},
		{"reused business authority", "policy", "business-assurance", "platform-team", "needs_evidence", "business_source_not_independent"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := func(role, name string) []byte {
				raw := supplyFixture(t, name)
				if tt.target == role {
					raw = bytes.ReplaceAll(raw, []byte(tt.from), []byte(tt.to))
				}
				return raw
			}
			policy := seedSupply(t, fixture("policy", "policy"))
			if tt.target == "advisory" {
				update := strings.NewReplacer("initial-advisory", "updated-advisory", "12:00:00Z", "12:19:00Z").Replace(string(fixture("advisory", "advisory")))
				addSupplyFixture(t, policy, "advisory", []byte(update))
			}
			for _, role := range []string{"runtime", "business"} {
				if tt.target != "omit-"+role {
					addSupplyFixture(t, policy, role, fixture(role, role+"-upgraded"))
				}
			}
			v := verifySupply(t, policy, "model-live", "DEMO-MODEL-01")
			if v.Decision != tt.decision || v.Reason != tt.reason || v.CloseRecommended {
				t.Fatalf("got %s/%s close=%t, want %s/%s", v.Decision, v.Reason, v.CloseRecommended, tt.decision, tt.reason)
			}
		})
	}
}
