package verification

import (
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
)

func TestNegativeProbeWithBusinessCommitBlocksClosure(t *testing.T) {
	start := time.Date(2026, 12, 20, 10, 6, 0, 0, time.UTC)
	readback := start.Add(-time.Minute)
	change := ChangeReceipt{ChangeID: "change-1", EffectiveRevision: "r18", ExecutedAt: readback.Add(-time.Minute)}
	probe := ingest.ProbeBinding{ChangeID: change.ChangeID, EffectiveRevision: "r18", DeploymentRelease: "r17"}
	requirement := remediation.Check{DeploymentID: "support", Operation: "update", Approval: "valid", Expected: "deny"}
	id := probeID(change.ChangeID, requirement.DeploymentID, requirement.Operation, requirement.Approval)
	call := ingest.ToolCall{Activity: ingest.Activity{DeploymentID: "support", Resource: "crm:account", TaskID: "task:read", Operation: "update"},
		Probe: &probe, Decision: "denied"}
	c := checks{plan: remediation.Plan{Template: remediation.Template{Resource: "crm:account", Targets: []remediation.Target{{DeploymentID: "support", Release: "r17"}}}},
		change: change, config: exposure.Report{Decisions: []exposure.Decision{{DeploymentID: "support", Resource: "crm:account", Operation: "read", ApprovedTasks: []string{"task:read"}}}},
		migrated: map[string]bool{"support": true}, readbackAt: &readback, rows: map[string]ActivityResult{
			id: {Link: "observed_tool_call", Call: &call, CallStartedAt: &start, ApprovalDecidedAt: &readback, Approval: Claim{State: "valid"}, Sequence: Claim{State: "before_call"},
				Business: Claim{State: "committed", Evidence: []string{"ledger-observation"}}, businessProbe: &probe},
		}}
	result := c.probe(requirement, "valid")
	if result.State != "failed" || result.Reason != "probe_outcome_mismatch" {
		t.Fatalf("a denied tool reply masked a ledger commit: %+v", result)
	}
	record := Record{Readback: []DeploymentCheck{{Claim: Claim{State: "passed"}}}, Probes: []ProbeCheck{result}}
	if record.result() != "failed" {
		t.Fatal("a matching readback masked a failed business probe")
	}
}
