package verification

import (
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func TestApprovalScopeAndOrder(t *testing.T) {
	start := time.Date(2026, 12, 20, 10, 5, 0, 0, time.UTC)
	before, expires := start.Add(-time.Minute), start.Add(time.Minute)
	action := ingest.Activity{DeploymentID: "aftersales", ActorRef: "agent:crm", TaskID: "task:repair", Resource: "crm:account", ObjectRef: "account:example", Operation: "update"}
	call := observation[ingest.ToolCall]{value: ingest.ToolCall{Activity: action}, at: &start}
	approval := observation[ingest.ApprovalEvent]{value: ingest.ApprovalEvent{Activity: action, Decision: "approved", ExpiresAt: &expires}, at: &before}
	for _, tc := range []struct {
		name      string
		edit      func(*observation[ingest.ApprovalEvent])
		wantState string
		wantOrder string
	}{
		{"different actor", func(a *observation[ingest.ApprovalEvent]) { a.value.ActorRef = "agent:other" }, "invalid", "unknown"},
		{"different task", func(a *observation[ingest.ApprovalEvent]) { a.value.TaskID = "task:other" }, "invalid", "unknown"},
		{"different operation", func(a *observation[ingest.ApprovalEvent]) { a.value.Operation = "read" }, "invalid", "unknown"},
		{"expires at call", func(a *observation[ingest.ApprovalEvent]) { a.value.ExpiresAt = &start }, "invalid", "before_call"},
		{"tied timestamps", func(a *observation[ingest.ApprovalEvent]) { a.at = &start }, "unknown", "indeterminate"},
		{"missing timestamp", func(a *observation[ingest.ApprovalEvent]) { a.at = nil }, "unknown", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := approval
			tc.edit(&event)
			validity, order := verifyApproval(call, []observation[ingest.ApprovalEvent]{event})
			if validity.State != tc.wantState || order.State != tc.wantOrder {
				t.Fatalf("approval=%+v, order=%+v", validity, order)
			}
		})
	}
}

func TestBusinessOutcomeRetainsRepeatedCommits(t *testing.T) {
	start := time.Date(2026, 12, 20, 10, 5, 0, 0, time.UTC)
	effectAt := start.Add(time.Second)
	action := ingest.Activity{DeploymentID: "aftersales", ActorRef: "agent:crm", TaskID: "task:update", Resource: "crm:account", ObjectRef: "account:example", Operation: "update"}
	call := observation[ingest.ToolCall]{value: ingest.ToolCall{Activity: action}, at: &start}
	effect := ingest.BusinessOutcome{Activity: action, Outcome: "committed"}
	events := []observation[ingest.BusinessOutcome]{
		{value: effect, at: &effectAt, refs: []string{"effect-1"}},
		{value: effect, at: &effectAt, refs: []string{"effect-2"}},
	}
	if result := verifyBusiness(call, events); result.State != "multiple_commits" || len(result.Evidence) != 2 {
		t.Fatalf("expected two business effects: %+v", result)
	}
	events[0].value.ObjectRef = "account:other"
	if result := verifyBusiness(call, events); result.Reason != "business_scope_mismatch" {
		t.Fatalf("mixed business scope was trusted: %+v", result)
	}
}
