package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ledger"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

func TestRiskPlanCheckReadsNativeSnapshotsWithoutChangingLedger(t *testing.T) {
	work := t.TempDir()
	if err := os.Mkdir(filepath.Join(work, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join("..", "..", "..", "examples", "enterprise", "crm")
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(fixture, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(work, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	run := func(args ...string) []byte {
		t.Helper()
		var out, diagnostics bytes.Buffer
		if err := runRisk(args, &out, &diagnostics); err != nil {
			t.Fatalf("%v: %v (%s)", args, err, diagnostics.String())
		}
		return out.Bytes()
	}
	reject := func(args ...string) {
		t.Helper()
		var out, diagnostics bytes.Buffer
		if err := runRisk(args, &out, &diagnostics); err == nil || out.Len() != 0 {
			t.Fatalf("unexpected result %s, error %v", out.String(), err)
		}
	}
	policy, err := ingest.ParsePolicy(read("import-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	policy.Sources = append(policy.Sources, ingest.Source{ID: "crm-bindings", Schema: remediation.BindingSnapshotSchema,
		Scope: policy.Sources[0].Scope, AuthorityRef: "observer:bindings"})
	policyBytes, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	path := write("policy.json", policyBytes)
	scope := []string{"--policy", path, "--region", "eu-demo", "--environment", "prod-sim", "--connector", "crm-shared"}
	load := func(source, name string) {
		t.Helper()
		run("import", "--policy", path, "--region", "eu-demo", "--source", source, "--input", filepath.Join(fixture, name))
	}
	show := func() []byte { return run(append([]string{"show"}, scope...)...) }
	load("directory", "directory.json")
	load("approved-tasks", "tasks.json")
	load("effective-permissions", "permissions.json")
	const baseline = "2026-12-20T10:03:00Z"
	const at = "2026-12-20T10:09:00Z"
	initial := run(append([]string{"assess", "--record", "--at", baseline}, scope...)...)
	var state ledger.State
	if err := json.Unmarshal(initial, &state); err != nil || len(state.Cases) != 1 {
		t.Fatal(err)
	}
	preview := append([]string{"plan", "--case", state.Cases[0].ID, "--template", filepath.Join(fixture, "binding-template.json"), "--at", baseline}, scope...)
	archived := run(preview...)
	var plan remediation.Plan
	if err := json.Unmarshal(archived, &plan); err != nil {
		t.Fatal(err)
	}
	planPath := write("plan.json", archived)
	receipt := bytes.ReplaceAll(read("verification/change-receipt.json"), []byte("bind-to-your-plan"), []byte(plan.ID))
	changePath := write("change.json", receipt)
	bindings := write("bindings.json", bytes.ReplaceAll([]byte(`{
		"schema":"catchclaw.direct-binding-snapshot/v1","data_class":"synthetic",
		"scope":{"tenant_id":"demo-eu","region":"eu-demo","environment":"prod-sim","connector":"crm-shared"},
		"plan_ref":"bind-to-your-plan",
		"source_id":"crm-bindings","batch_id":"bindings-r18","change_id":"crm-repair-1","effective_revision":"r18",
		"observed_at":"2026-12-20T10:04:30Z","available_at":"2026-12-20T10:05:00Z","complete":true,
		"bindings":[
			{"deployment_id":"support-01","release":"r17","binding":"crm:read-only","observation_id":"b-support"},
			{"deployment_id":"analytics-01","release":"r17","binding":"crm:read-only","observation_id":"b-analytics"},
			{"deployment_id":"aftersales-01","release":"r17","binding":"crm:shared-update","observation_id":"b-aftersales"}
		]
	}`), []byte("bind-to-your-plan"), []byte(plan.ID)))
	args := append([]string{"plan", "--check-plan", planPath, "--change", changePath, "--bindings", bindings, "--at", at}, scope...)
	var result remediation.BindingCheck
	if err := json.Unmarshal(run(args...), &result); err != nil || result.State != "needs_evidence" || result.BindingChanges != nil {
		t.Fatal("the original grants cannot serve as post-change evidence", result, err)
	}
	load("directory", "verification/directory-readback.json")
	load("approved-tasks", "verification/task-readback.json")
	load("effective-permissions", "verification/permission-readback.json")
	raw := run(args...)
	if err := json.Unmarshal(raw, &result); err != nil || result.State != "satisfied" || result.BindingChanges == nil ||
		len(result.BindingChanges) != 0 || result.PlanRef != plan.ID || len(result.Results) != 3 || result.BindingAuthority != "observer:bindings" {
		t.Fatal(result, err)
	}
	if !bytes.Equal(raw, run(args...)) || !bytes.Equal(initial, show()) || !bytes.Equal(archived, run(preview...)) {
		t.Fatal("comparison changed the plan, ledger or its own replay")
	}
	reject(append(slices.Clone(args), "--case", plan.CaseID)...)
	reject(append(slices.Clone(args), "--close")...)
	reject("plan", "--check-plan", planPath, "--change", changePath)
	bad := slices.Clone(args)
	bad[2] = write("tampered.json", bytes.Replace(archived, []byte("crm:read-only"), []byte("crm:other"), 1))
	reject(bad...)
	bad[2] = write("alias.json", bytes.Replace(archived, []byte(`"case_id"`), []byte(`"Case_ID"`), 1))
	reject(bad...)
	bad = slices.Clone(args)
	bad[4] = write("wrong-scope.json", bytes.Replace(receipt, []byte("demo-eu"), []byte("other-eu"), 1))
	reject(bad...)
	if !bytes.Equal(initial, show()) {
		t.Fatal("rejected comparison changed the ledger")
	}
	// A configuration-only match does not replace business probes.
	verify := append([]string{"verify", "--plan", planPath, "--change", changePath, "--at", at}, scope...)
	var record verification.Record
	if err := json.Unmarshal(run(verify...), &record); err != nil || record.Decision != "needs_evidence" {
		t.Fatal(err, record.Decision)
	}
	pending := show()
	if !bytes.Equal(raw, run(args...)) || !bytes.Equal(pending, show()) {
		t.Fatal("comparison disturbed pending verification")
	}
	for _, pair := range [][2]string{{"tool-calls", "tool-probes"}, {"approvals", "approval-probes"}, {"business-outcomes", "business-probes"}} {
		load(pair[0], "verification/"+pair[1]+".json")
	}
	if err := json.Unmarshal(run(verify...), &record); err != nil || record.Decision != "ready_to_close" || len(record.Probes) != 12 {
		t.Fatal(err, record.Decision)
	}
}
