package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

func TestRiskBehaviorExample(t *testing.T) {
	fixture := filepath.Join("..", "..", "..", "examples", "enterprise", "behavior", "demo")
	dir := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(fixture, "import-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, "import-policy.json")
	if err := os.WriteFile(policy, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "behavior-out"), 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) []byte {
		t.Helper()
		var out, diag bytes.Buffer
		if err := runRisk(args, &out, &diag); err != nil {
			t.Fatalf("risk %q: %v (%s)", args, err, diag.String())
		}
		return out.Bytes()
	}
	for _, source := range []string{"directory", "effective-permissions", "approved-tasks", "task-instances", "business-approvals", "tool-runtime", "business-ledger"} {
		input := filepath.Join(fixture, source+".json")
		run("import", "--policy", policy, "--source", source, "--region", "eu-demo", "--input", input)
	}
	out := run("behavior", "--policy", policy, "--region", "eu-demo", "--environment", "prod-sim",
		"--connector", "refund-shared", "--at", "2026-12-20T10:10:00Z", "--task", "T-17")
	validateRiskSchema(t, "task-behavior-report-v1.schema.json", out)
	var got verification.BehaviorReport
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.Decision != "violated" || got.TransactionCount != 2 || got.GrossMinor == nil || *got.GrossMinor != 12000 ||
		got.ExcessMinor == nil || *got.ExcessMinor != 2000 || !slices.Contains(got.ReasonCodes, "amount_limit_exceeded") {
		t.Fatalf("wrong delegated refund result: %s", out)
	}
}
