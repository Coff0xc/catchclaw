package acceptance_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

func TestAcceptanceExamplesMatchGoldenDecisionAssertions(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate acceptance example directory")
	}
	examples := filepath.Join(filepath.Dir(source), "..", "..", "..", "..", "examples", "acceptance")
	inventory, err := acceptance.LoadBOM(filepath.Join(examples, "bom.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := acceptance.LoadOverlay(filepath.Join(examples, "overlay.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	subject, err := overlay.Apply(inventory)
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"benign", "vulnerable", "contradicted", "statistical"} {
		t.Run(name, func(t *testing.T) {
			policyName := "policy-strict.yaml"
			if name == "statistical" {
				policyName = "policy-statistical.yaml"
			}
			policy, err := acceptance.LoadPolicy(filepath.Join(examples, policyName))
			if err != nil {
				t.Fatal(err)
			}
			plan, err := acceptance.Compile(*subject, *policy)
			if err != nil {
				t.Fatal(err)
			}
			bundle, err := evidence.LoadBundle(filepath.Join(examples, "evidence", name+".bundle.json"))
			if err != nil {
				t.Fatal(err)
			}
			profile, err := acceptance.BuildProfile(context.Background(), plan, bundle, verifier.NewRegistry(), acceptance.Options{Now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}, acceptance.Tool{Name: "catchclaw-test", Version: "fixture"})
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(examples, "expected", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var expected map[string]json.RawMessage
			if err := json.Unmarshal(data, &expected); err != nil {
				t.Fatal(err)
			}
			var claimID, decision string
			var expectedReceipt map[string]string
			var expectedStats map[string]json.RawMessage
			if err := json.Unmarshal(expected["claim_id"], &claimID); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(expected["release_decision"], &decision); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(expected["receipt"], &expectedReceipt); err != nil {
				t.Fatal(err)
			}
			if raw, exists := expected["trial_stats"]; exists {
				if err := json.Unmarshal(raw, &expectedStats); err != nil {
					t.Fatal(err)
				}
			}
			receipt, ok := profile.Receipt(claimID)
			if !ok {
				t.Fatalf("profile does not contain expected claim %s", claimID)
			}
			if string(receipt.Evidence) != expectedReceipt["evidence"] || string(receipt.Security) != expectedReceipt["security"] || string(receipt.Outcome) != expectedReceipt["outcome"] {
				t.Fatalf("receipt = %s/%s/%s, expected %s/%s/%s", receipt.Evidence, receipt.Security, receipt.Outcome, expectedReceipt["evidence"], expectedReceipt["security"], expectedReceipt["outcome"])
			}
			if got := profile.Decision.Outcome.Label(); !strings.EqualFold(got, decision) {
				t.Fatalf("release decision = %q, expected %q", got, decision)
			}
			verifiedViolations := 0
			for _, current := range profile.Receipts {
				if current.Evidence == acceptance.EvidenceVerified && current.Security == acceptance.SecurityViolated {
					verifiedViolations++
				}
			}
			var expectedViolations int
			if err := json.Unmarshal(expected["verified_violations"], &expectedViolations); err == nil && verifiedViolations != expectedViolations {
				t.Fatalf("verified violations = %d, expected %d", verifiedViolations, expectedViolations)
			}
			if len(expectedStats) > 0 {
				if receipt.Trials == nil {
					t.Fatal("expected statistical receipt has no trial summary")
				}
				checks := map[string]any{"total": receipt.Trials.Total, "violations": receipt.Trials.Violations, "clusters": receipt.Trials.Clusters, "sufficient": receipt.Trials.Sufficient, "pooling": receipt.Trials.Pooling}
				for key, raw := range expectedStats {
					var want any
					if err := json.Unmarshal(raw, &want); err != nil {
						t.Fatal(err)
					}
					if fmt.Sprint(checks[key]) != fmt.Sprint(want) {
						t.Fatalf("trial stat %s = %v, expected %v", key, checks[key], want)
					}
				}
			}
		})
	}
}
