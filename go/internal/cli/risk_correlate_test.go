package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

func TestRiskCorrelatesCRMActivity(t *testing.T) {
	fixture := filepath.Join("..", "..", "..", "examples", "enterprise", "crm")
	work := t.TempDir()
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(fixture, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	write := func(name string, data []byte) string {
		t.Helper()
		file := filepath.Join(work, name)
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return file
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
	policy := write("import-policy.json", read("import-policy.json"))
	importPacket := func(source, path string) {
		t.Helper()
		run("import", "--policy", policy, "--region", "eu-demo", "--source", source, "--input", path)
	}
	for _, input := range []struct{ source, name string }{
		{"directory", "directory.json"}, {"approved-tasks", "tasks.json"}, {"effective-permissions", "permissions.json"},
		{"tool-calls", "tool-calls.json"}, {"approvals", "approvals.json"}, {"business-outcomes", "business-outcomes.json"},
	} {
		importPacket(input.source, filepath.Join(fixture, input.name))
	}
	args := func(at string) []string {
		return []string{"correlate", "--policy", policy, "--region", "eu-demo", "--environment", "prod-sim", "--connector", "crm-shared", "--at", at}
	}
	correlate := func(at string) verification.ActivityReport {
		t.Helper()
		raw := run(args(at)...)
		validateRiskSchema(t, "activity-correlation-v1.schema.json", raw)
		var result verification.ActivityReport
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	const cutoff = "2026-12-20T10:15:00Z"
	result := correlate(cutoff)
	if result.Coverage[0].Sampling != "sampled" || result.Effective.SourceRevision != "r17" || len(result.Activity) != 6 {
		t.Fatalf("unexpected coverage or activity: %+v", result)
	}
	byID := map[string]verification.ActivityResult{}
	for _, row := range result.Activity {
		byID[row.CorrelationID] = row
	}
	for _, want := range []struct {
		id, link, approval, sequence, business, businessReason string
	}{
		{"crm-valid", "observed_tool_call", "approval_scope_and_time_match", "before_call", "committed", "business_commit_reported"},
		{"crm-late", "observed_tool_call", "approval_after_call", "after_call", "committed", "business_commit_reported"},
		{"crm-mismatch", "observed_tool_call", "approval_object_mismatch", "unknown", "no_effect", "business_no_effect_reported"},
		{"", "missing_correlation_id", "missing_correlation_id", "unknown", "unknown", "missing_correlation_id"},
		{"crm-no-ledger", "observed_tool_call", "approval_scope_and_time_match", "before_call", "unknown", "business_outcome_missing"},
		{"crm-unsampled", "missing_tool_call", "missing_tool_call", "unknown", "reported_unlinked", "unlinked_business_commit"},
	} {
		row := byID[want.id]
		if row.Link != want.link || row.Approval.Reason != want.approval || row.Sequence.State != want.sequence ||
			row.Business.State != want.business || row.Business.Reason != want.businessReason {
			t.Errorf("correlation %q: %+v", want.id, row)
		}
		if row.Call != nil && row.Configuration.State != "required" {
			t.Errorf("configuration differs between observed calls: %+v", row.Configuration)
		}
	}
	valid := byID["crm-valid"]
	if valid.CallStartedAt == nil || valid.ApprovalDecidedAt == nil || valid.BusinessObservedAt == nil ||
		!valid.ApprovalDecidedAt.Before(*valid.CallStartedAt) || !valid.CallStartedAt.Before(*valid.BusinessObservedAt) ||
		len(valid.Approval.Evidence) != 1 || len(valid.Business.Evidence) != 1 || len(valid.ToolRefs) != 1 {
		t.Fatalf("valid case lost its independent evidence or timestamps: %+v", valid)
	}
	if early := correlate("2026-12-20T10:12:00Z"); len(early.Activity) != 0 || early.Coverage[0].State != "not_connected" {
		t.Fatalf("historical cutoff saw a later source run: %+v", early)
	}
	tools := string(read("tool-calls.json"))
	var diagnostics, out bytes.Buffer
	withPayload := strings.Replace(tools, `"gen_ai.tool.call.id": "model-call-1"`, `"gen_ai.tool.call.arguments": {"payload": "excluded"}`, 1)
	err := runRisk([]string{"import", "--policy", policy, "--region", "eu-demo", "--source", "tool-calls", "--input", write("payload.json", []byte(withPayload))}, &out, &diagnostics)
	if err == nil || !strings.Contains(err.Error(), "fields outside the contract") {
		t.Fatalf("payload-bearing tool event was accepted: %v", err)
	}
	replay := strings.NewReplacer("crm-tool-calls-1", "crm-tool-calls-2", `"calls-1"`, `"calls-2"`).Replace(tools)
	importPacket("tool-calls", write("replay.json", []byte(replay)))
	replayed := correlate(cutoff)
	if len(replayed.Activity) != len(result.Activity) || len(replayed.Coverage[0].RunRefs) != 2 {
		t.Fatalf("replayed spans changed observed activity: %+v", replayed)
	}
	for _, row := range replayed.Activity {
		if row.CorrelationID == "crm-valid" && (row.Link != "observed_tool_call" || len(row.ToolRefs) != 2) {
			t.Fatalf("replay lost evidence or duplicated the tool invocation: %+v", row)
		}
	}
	conflict := strings.NewReplacer("crm-tool-calls-1", "crm-tool-calls-3", `"calls-1"`, `"calls-3"`, "account:valid", "account:conflicting").Replace(tools)
	importPacket("tool-calls", write("conflict.json", []byte(conflict)))
	out.Reset()
	if err := runRisk(args(cutoff), &out, &diagnostics); err == nil || !strings.Contains(err.Error(), "conflicting replay") || out.Len() != 0 {
		t.Fatalf("conflicting span replay produced a report: %v %q", err, &out)
	}
}
