package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

func importIngressFixture(t *testing.T, policy, source, fixture string, change func([]byte) []byte) {
	t.Helper()
	raw := perimeterFixture(t, fixture)
	if change != nil {
		raw = change(raw)
	}
	if err := importPerimeter(t, policy, source, raw); err != nil {
		t.Fatal(err)
	}
}

func verifyIngress(t *testing.T, policy, id string, extra ...string) perimeter.Verification {
	t.Helper()
	path := filepath.Join(t.TempDir(), "change.json")
	if err := os.WriteFile(path, perimeterFixture(t, "change-"+id), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	args := append(perimeterArgs("perimeter-verify", policy, "12:21:00"), "--endpoint", id, "--before-at", "2026-12-20T12:01:00Z", "--change", path)
	if err := runRisk(append(args, extra...), &output, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report perimeter.Verification
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func TestRiskPerimeterVerifyRecoveryAndRecurrence(t *testing.T) {
	policy := perimeterPolicy(t, nil)
	seedPerimeter(t, policy, "assets", "gateway", "external")
	importIngressFixture(t, policy, "gateway", "gateway-repaired", nil)
	importIngressFixture(t, policy, "external", "external-repaired", nil)
	importIngressFixture(t, policy, "business", "business-repaired", nil)
	for _, endpoint := range []string{"agent-admin", "support-mcp"} {
		r := verifyIngress(t, policy, endpoint)
		if r.Decision != "ready_to_close" || !r.CloseRecommended || r.CaseID == "" || len(r.BusinessChecks) != 2 {
			t.Fatalf("expected verified ingress repair for %s, got %+v", endpoint, r)
		}
		for _, c := range r.BusinessChecks {
			if c.State != "passed" || c.Evidence == nil {
				t.Fatalf("%s business case lost its proof: %+v", endpoint, c)
			}
		}
	}
	before := verifyIngress(t, policy, "support-mcp")
	importIngressFixture(t, policy, "gateway", "gateway-recurrence", nil)
	importIngressFixture(t, policy, "external", "external-recurrence", nil)
	after := verifyIngress(t, policy, "support-mcp", "--follow-at", "2026-12-20T12:31:00Z")
	if after.Decision != "reopened" || after.CloseRecommended || after.CaseID != before.CaseID || after.FollowUp == nil {
		t.Fatalf("verified case did not reopen with its original identity: %+v", after)
	}
	baselineA, _ := json.Marshal(before.Baseline)
	baselineB, _ := json.Marshal(after.Baseline)
	readbackA, _ := json.Marshal(before.Readback)
	readbackB, _ := json.Marshal(after.Readback)
	if !bytes.Equal(baselineA, baselineB) || !bytes.Equal(readbackA, readbackB) {
		t.Fatal("follow-up altered baseline or repair evidence")
	}
	requirePerimeterFinding(t, *after.FollowUp, "support-mcp", "confirmed_risk", "public_authentication_weakened")
	if changed := verifyIngress(t, policy, "agent-admin", "--follow-at", "2026-12-20T12:31:00Z"); changed.CloseRecommended || changed.Decision != "needs_evidence" || changed.Reason != "follow_up_revision_requires_review" {
		t.Fatalf("different gateway revision reused old business checks: %+v", changed)
	}
}

func TestRiskPerimeterVerifySameRevisionFollowUp(t *testing.T) {
	policy := perimeterPolicy(t, nil)
	seedPerimeter(t, policy, "assets", "gateway", "external")
	for _, source := range []string{"gateway", "external", "business"} {
		importIngressFixture(t, policy, source, source+"-repaired", nil)
	}
	importIngressFixture(t, policy, "gateway", "gateway-recurrence", func(raw []byte) []byte {
		return bytes.ReplaceAll(raw, []byte("gateway-v3"), []byte("gateway-v2"))
	})
	importIngressFixture(t, policy, "external", "external-recurrence", nil)
	got := verifyIngress(t, policy, "agent-admin", "--follow-at", "2026-12-20T12:31:00Z")
	if !got.CloseRecommended || got.Decision != "ready_to_close" || got.Reason != "follow_up_controls_as_expected" {
		t.Fatalf("same gateway revision lost verified business checks: %+v", got)
	}
}

func TestRiskPerimeterVerifyKeepsIncompleteOrFailedRepairsOpen(t *testing.T) {
	tests := []struct {
		name, omit, apply, from, to, decision, reason string
	}{
		{name: "missing independent readback", omit: "external", decision: "needs_evidence", reason: "post_change_readback_missing"},
		{name: "missing business result", omit: "business", decision: "needs_evidence", reason: "business_checks_incomplete"},
		{name: "wrong gateway revision", apply: "gateway", from: "gateway-v2", to: "gateway-v3", decision: "needs_evidence", reason: "effective_revision_mismatch"},
		{name: "wrong business revision", apply: "business", from: "gateway-v2", to: "gateway-v3", decision: "needs_evidence", reason: "business_checks_incomplete"},
		{name: "business regression", apply: "business", from: `"outcome": "allowed"`, to: `"outcome": "denied"`, decision: "failed", reason: "business_check_failed"},
		{name: "unauthorized business access", apply: "business", from: `"outcome": "denied"`, to: `"outcome": "allowed"`, decision: "failed", reason: "business_check_failed"},
		{name: "public exposure persists", apply: "external", from: `"visibility": "private"`, to: `"visibility": "public"`, decision: "failed", reason: "risk_persists_after_change"},
		{name: "business authority reused", apply: "policy", from: "business-assurance", to: "external-assurance", decision: "needs_evidence", reason: "business_source_not_independent"},
		{name: "stale business readback", apply: "business", from: "12:20:00Z", to: "12:09:00Z", decision: "needs_evidence", reason: "business_checks_incomplete"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mutate := func(source string) func([]byte) []byte {
				if source != tt.apply {
					return nil
				}
				return func(raw []byte) []byte { return []byte(strings.ReplaceAll(string(raw), tt.from, tt.to)) }
			}
			policy := perimeterPolicy(t, mutate("policy"))
			seedPerimeter(t, policy, "assets", "gateway", "external")
			for _, source := range []string{"gateway", "external", "business"} {
				if source != tt.omit {
					importIngressFixture(t, policy, source, source+"-repaired", mutate(source))
				}
			}
			got := verifyIngress(t, policy, "agent-admin")
			if got.Decision != tt.decision || got.Reason != tt.reason || got.CloseRecommended {
				t.Fatalf("expected %s / %s, got %s / %s, close=%t", tt.decision, tt.reason, got.Decision, got.Reason, got.CloseRecommended)
			}
		})
	}
}
