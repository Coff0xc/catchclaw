package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ledger"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestRiskPlanPreviewsScopedCRMRepair(t *testing.T) {
	repo := filepath.Join("..", "..", "..")
	fixture := filepath.Join(repo, "examples", "enterprise", "crm")
	work := t.TempDir()
	const cutoff = "2026-12-20T10:03:00Z"
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(work, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	run := func(args ...string) []byte {
		t.Helper()
		var out, diagnostics bytes.Buffer
		if err := runRisk(args, &out, &diagnostics); err != nil {
			t.Fatalf("risk %v: %v (%s)", args, err, diagnostics.String())
		}
		return out.Bytes()
	}
	if err := os.Mkdir(filepath.Join(work, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	policy := write("policy.json", read(filepath.Join(fixture, "import-policy.json")))
	importPacket := func(source, path string) {
		t.Helper()
		run("import", "--policy", policy, "--region", "eu-demo", "--source", source, "--input", path)
	}
	importPacket("directory", filepath.Join(fixture, "directory.json"))
	importPacket("approved-tasks", filepath.Join(fixture, "tasks.json"))
	importPacket("effective-permissions", filepath.Join(fixture, "permissions.json"))
	scope := []string{"--policy", policy, "--region", "eu-demo", "--environment", "prod-sim", "--connector", "crm-shared"}
	first := run(append([]string{"assess", "--at", cutoff, "--record"}, scope...)...)
	var state ledger.State
	if err := json.Unmarshal(first, &state); err != nil || len(state.Cases) != 1 {
		t.Fatalf("expected one risk case: %s (%v)", first, err)
	}
	caseID := state.Cases[0].ID
	planArgs := func(at, template string) []string {
		return append([]string{"plan", "--at", at, "--case", caseID, "--template", template}, scope...)
	}
	templatePath := filepath.Join(fixture, "binding-template.json")
	raw := run(planArgs(cutoff, templatePath)...)
	var plan remediation.Plan
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	validateRiskSchema(t, "change-plan-v1.schema.json", raw)
	if plan.CaseID != caseID || plan.CaseRevision != state.Cases[0].Revision || plan.Mode != "synthetic_simulation" ||
		plan.Effective.SourceRevision != "r17" || len(plan.Alternatives) != 2 {
		t.Fatalf("wrong plan preconditions: %s", raw)
	}
	global, split := plan.Alternatives[0], plan.Alternatives[1]
	if global.Status != "blocked_by_regression" || split.Status != "ready_for_review" || len(global.Checks) != 9 || len(split.Checks) != 9 {
		t.Fatalf("wrong preview statuses or coverage: %s", raw)
	}
	if !slices.Contains(global.Checks, remediation.Check{DeploymentID: "aftersales-01", Operation: "update", Approval: "valid",
		Expected: "allow", Before: "allow", Projected: "deny"}) {
		t.Fatal("shared change did not show the aftersales regression")
	}
	var changed []string
	for _, binding := range split.BindingChanges {
		changed = append(changed, binding.DeploymentID)
		if binding.From != "crm:shared-update" || binding.To != "crm:read-only" {
			t.Fatalf("wrong binding change: %+v", binding)
		}
	}
	if !slices.Equal(changed, []string{"analytics-01", "support-01"}) {
		t.Fatalf("changed wrong deployment bindings: %v", changed)
	}
	for _, check := range split.Checks {
		want := "deny"
		if check.Operation == "read" || (check.DeploymentID == "aftersales-01" && check.Approval == "valid") {
			want = "allow"
		}
		if check.Projected != want || check.Expected != want {
			t.Fatalf("wrong projected workflow outcome: %+v", check)
		}
	}
	if replay := run(planArgs(cutoff, templatePath)...); !bytes.Equal(raw, replay) {
		t.Fatal("preview changed during an identical replay")
	}
	if after := run(append([]string{"show"}, scope...)...); !bytes.Equal(first, after) {
		t.Fatal("preview modified the risk ledger")
	}
	assertRejected := func(at, path, want string) {
		t.Helper()
		var out, diagnostics bytes.Buffer
		err := runRisk(planArgs(at, path), &out, &diagnostics)
		if err == nil || !strings.Contains(err.Error(), want) || out.Len() != 0 {
			t.Fatalf("expected preview rejection %q, got %v and %q", want, err, out.String())
		}
	}
	assertRejected("2026-12-20T10:15:00Z", templatePath, "replan: cutoff")
	wrongRelease := bytes.Replace(read(templatePath), []byte(`"release": "r17"`), []byte(`"release": "r16"`), 1)
	assertRejected(cutoff, write("wrong-release.json", wrongRelease), "different identity or release")
	wrongScope := bytes.Replace(read(templatePath), []byte(`"tenant_id": "demo-eu"`), []byte(`"tenant_id": "other-demo"`), 1)
	assertRejected(cutoff, write("wrong-scope.json", wrongScope), "same scope")
	later := strings.NewReplacer("r17", "r18", "T10:00:00Z", "T10:04:00Z", "T10:01:00Z", "T10:05:00Z")
	permissions := read(filepath.Join(fixture, "permissions.json"))
	importPacket("effective-permissions", write("permissions-r18.json", []byte(later.Replace(string(permissions)))))
	assertRejected("2026-12-20T10:06:00Z", templatePath, "replan: effective permission revision changed")
}

func validateRiskSchema(t *testing.T, file string, data []byte) {
	t.Helper()
	schemaURL := "https://catchclaw.dev/schemas/" + file
	schema, err := os.ReadFile(filepath.Join("..", "..", "..", "schemas", file))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schema))
	if err != nil {
		t.Fatal(err)
	}
	if err := compiler.AddResource(schemaURL, doc); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile(schemaURL)
	if err != nil {
		t.Fatal(err)
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := compiled.Validate(value); err != nil {
		t.Fatal(err)
	}
}
