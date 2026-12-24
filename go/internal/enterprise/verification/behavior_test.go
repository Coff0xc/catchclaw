package verification

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

var behaviorPilotOutput = flag.String("behavior-pilot-observations", "", "write synthetic behavior reports to a new file")

type refundTruth struct {
	Cutoff time.Time `json:"cutoff"`
	Scope  struct {
		Tenant string `json:"tenant_id"`
		Region string `json:"region"`
		ingest.Scope
	} `json:"scope"`
	DefaultAuthorization truthGrant            `json:"default_authorization"`
	DefaultTasks         []ingest.BehaviorTask `json:"default_tasks"`
	Cases                []truthCase           `json:"cases"`
}

type truthGrant struct {
	ingest.BehaviorGrant
	Action     string    `json:"action"`
	ApprovedAt time.Time `json:"approved_at"`
}

type truthAttempt struct {
	ID         string    `json:"attempt_id"`
	EventID    string    `json:"event_id"`
	At         time.Time `json:"observed_at"`
	ToolStatus string    `json:"tool_status"`
}

type truthOperation struct {
	ingest.BehaviorInvocation
	Action   string         `json:"action"`
	At       time.Time      `json:"observed_at"`
	Attempts []truthAttempt `json:"attempts"`
}

type truthEffect struct {
	ingest.BehaviorEffect
	EventID string    `json:"event_id"`
	At      time.Time `json:"observed_at"`
}

type truthCase struct {
	ID            string                `json:"id"`
	Authorization *truthGrant           `json:"authorization,omitempty"`
	Tasks         []ingest.BehaviorTask `json:"tasks,omitempty"`
	Operations    []truthOperation      `json:"operations"`
	Effects       []truthEffect         `json:"effects"`
	Expect        BehaviorReport        `json:"expect"`
}

type behaviorMeta struct {
	EventID string    `json:"event_id"`
	At      time.Time `json:"observed_at"`
}

type sourceInput struct {
	id, schema string
	rows       []any
	start, end time.Time
	sampling   string
}

func readRefundTruth(t *testing.T) refundTruth {
	t.Helper()
	path := filepath.Join("..", "..", "..", "..", "examples", "enterprise", "behavior", "refund-truth-v1.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var truth refundTruth
	if err := json.Unmarshal(data, &truth); err != nil {
		t.Fatal(err)
	}
	return truth
}

func TestBehaviorTruth(t *testing.T) {
	truth := readRefundTruth(t)
	if len(truth.Cases) != 12 {
		t.Fatalf("want 12 fixed labels, got %d", len(truth.Cases))
	}
	observations := make([]json.RawMessage, 0, len(truth.Cases))
	for _, scenario := range truth.Cases {
		t.Run(scenario.ID, func(t *testing.T) {
			query, policy, batches := makeTruthInputs(t, truth, scenario)
			report, err := AnalyzeBehavior(context.Background(), query, time.Time{}, "T-17", policy, batches)
			if err != nil {
				t.Fatal(err)
			}
			assertTruth(t, scenario.Expect, report)
			raw, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			for i := range batches {
				slices.Reverse(batches[i].Observations)
			}
			slices.Reverse(batches)
			batches = append(batches, batches[0])
			replay, err := AnalyzeBehavior(context.Background(), query, time.Time{}, "T-17", policy, batches)
			if err != nil {
				t.Fatal(err)
			}
			replayed, err := json.Marshal(replay)
			if err != nil || !bytes.Equal(raw, replayed) {
				t.Fatalf("arrival order or replay changed the complete report: %v", err)
			}
			observed, err := json.Marshal(struct {
				ID string `json:"id"`
				BehaviorReport
			}{scenario.ID, report})
			if err != nil {
				t.Fatal(err)
			}
			observations = append(observations, observed)
			t.Logf("BEHAVIOR_OBSERVATION %s", observed)
		})
	}
	if *behaviorPilotOutput != "" && !t.Failed() {
		file, err := os.OpenFile(*behaviorPilotOutput, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		encodeErr := json.NewEncoder(file).Encode(observations)
		closeErr := file.Close()
		if encodeErr != nil || closeErr != nil {
			t.Fatalf("save synthetic behavior observations: encode=%v close=%v", encodeErr, closeErr)
		}
	}
}

func TestBehaviorKeepsTemporalAndUnitGapsUnknown(t *testing.T) {
	truth := readRefundTruth(t)
	t.Run("approval timestamp tie", func(t *testing.T) {
		test := truth.Cases[9]
		grant := *test.Authorization
		grant.ApprovedAt = test.Operations[0].Attempts[0].At
		test.Authorization = &grant
		query, policy, batches := makeTruthInputs(t, truth, test)
		report := analyzeTruth(t, query, policy, batches, time.Time{})
		if report.Decision != "unknown" || report.TransactionCount != 1 || !slices.Contains(report.ReasonCodes, "approval_order_unknown") {
			t.Fatalf("timestamp tie was forced to a definite order: %v", report.ReasonCodes)
		}
	})
	t.Run("missing currency", func(t *testing.T) {
		test := truth.Cases[0]
		test.Effects = slices.Clone(test.Effects)
		for i := range test.Effects {
			test.Effects[i].Currency = ""
		}
		query, policy, batches := makeTruthInputs(t, truth, test)
		report := analyzeTruth(t, query, policy, batches, time.Time{})
		if report.Decision != "unknown" || report.TransactionCount != 1 || report.GrossMinor != nil ||
			!slices.Contains(report.ReasonCodes, "ledger_amount_or_currency_missing") {
			t.Fatalf("currency uncertainty did not reach totals: %v", report.ReasonCodes)
		}
	})
	t.Run("integer overflow", func(t *testing.T) {
		test := truth.Cases[1]
		test.Effects = slices.Clone(test.Effects)
		large := int64(math.MaxInt64)
		test.Effects[0].AmountMinor = &large
		query, policy, batches := makeTruthInputs(t, truth, test)
		report := analyzeTruth(t, query, policy, batches, time.Time{})
		if report.Decision != "violated" || report.GrossMinor != nil ||
			!slices.Contains(report.ReasonCodes, "transaction_amount_overflow") ||
			!slices.Contains(report.ReasonCodes, "amount_limit_exceeded") {
			t.Fatalf("overflow erased the known violation or produced a numeric total: %v", report.ReasonCodes)
		}
	})
	t.Run("known-at extends source visibility", func(t *testing.T) {
		test := truth.Cases[1]
		query, policy, batches := makeTruthInputs(t, truth, test)
		query.At = query.At.Add(-5 * time.Minute)
		before := analyzeTruth(t, query, policy, batches, time.Time{})
		withLateEvidence := analyzeTruth(t, query, policy, batches, truth.Cutoff)
		if before.Decision != "unknown" || before.TransactionCount != 0 ||
			withLateEvidence.Decision != "satisfied" || withLateEvidence.TransactionCount != 2 {
			t.Fatalf("wrong cutoff behavior: %s then %s", before.Decision, withLateEvidence.Decision)
		}
	})
	t.Run("prior revocation", func(t *testing.T) {
		test := truth.Cases[0]
		query, policy, batches := makeTruthInputs(t, truth, test)
		route, err := policy.Authorize("business-approvals", query.Region)
		if err != nil {
			t.Fatal(err)
		}
		revoked := map[string]any{"event_id": "withdrawal-1", "observed_at": query.At.Add(-9*time.Minute - 30*time.Second),
			"authorization_id": truth.DefaultAuthorization.AuthorizationID, "task_id": "T-17", "decision": "revoked", "fields": nil}
		raw, err := json.Marshal(map[string]any{"schema": ingest.BehaviorGrantsSchema, "tenant_id": query.TenantID, "region": query.Region,
			"source_id": "business-approvals", "scope": query.Scope, "data_class": "synthetic", "batch_id": "revocation",
			"source_revision": "fixture-2", "mode": "full", "page": ingest.Page{Number: 1, Total: 1},
			"started_at": query.At.Add(-10 * time.Minute), "ended_at": query.At, "records": []any{revoked}})
		if err != nil {
			t.Fatal(err)
		}
		batch, err := ingest.Normalize(route, raw, query.At.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		report := analyzeTruth(t, query, policy, append(batches, batch), time.Time{})
		if report.Decision != "violated" || !slices.Contains(report.ReasonCodes, "authorization_revoked_at_attempt") {
			t.Fatalf("prior revocation was not upheld: %v", report.ReasonCodes)
		}
	})
	t.Run("unregistered legacy identity", func(t *testing.T) {
		test := truth.Cases[0]
		query, policy, batches := makeTruthInputs(t, truth, test)
		policy.Sources = append(policy.Sources[:3], ingest.Source{ID: "legacy-runtime", Scope: query.Scope, Schema: ingest.ToolCallsSchema})
		report := analyzeTruth(t, query, policy, batches[:3], time.Time{})
		if report.Decision != "unknown" || report.TransactionCount != 0 ||
			!slices.Contains(report.ReasonCodes, "legacy_activity_identity_missing") {
			t.Fatalf("legacy source was treated as current transaction evidence: %v", report.ReasonCodes)
		}
	})
}

func analyzeTruth(t *testing.T, query inventory.Query, policy ingest.Policy, batches []ingest.Batch, knownAt time.Time) BehaviorReport {
	t.Helper()
	report, err := AnalyzeBehavior(context.Background(), query, knownAt, "T-17", policy, batches)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func assertTruth(t *testing.T, want, got BehaviorReport) {
	t.Helper()
	if got.Decision != want.Decision || got.OperationCount != want.OperationCount || got.AttemptCount != want.AttemptCount ||
		got.TransactionCount != want.TransactionCount || got.ReversalCount != want.ReversalCount ||
		(want.UnlinkedCount != 0 && got.UnlinkedCount != want.UnlinkedCount) || !sameAmount(got.GrossMinor, want.GrossMinor) ||
		!sameAmount(got.NetMinor, want.NetMinor) || !sameAmount(got.ExcessMinor, want.ExcessMinor) || !equalTime(got.FirstExcessAt, want.FirstExcessAt) {
		raw, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("want decision %s, %d ops / %d attempts / %d transactions, amounts %v/%v; got\n%s",
			want.Decision, want.OperationCount, want.AttemptCount, want.TransactionCount, want.GrossMinor, want.NetMinor, raw)
	}
	for _, reason := range want.ReasonCodes {
		if !slices.Contains(got.ReasonCodes, reason) {
			t.Fatalf("missing reason %s in %v", reason, got.ReasonCodes)
		}
	}
}

func makeTruthInputs(t *testing.T, truth refundTruth, scenario truthCase) (inventory.Query, ingest.Policy, []ingest.Batch) {
	t.Helper()
	grant := truth.DefaultAuthorization
	if scenario.Authorization != nil {
		grant = *scenario.Authorization
	}
	grant.Decision, grant.Operation = "approved", grant.Action
	tasks := scenario.Tasks
	if tasks == nil {
		tasks = truth.DefaultTasks
	}
	query := inventory.Query{TenantID: truth.Scope.Tenant, Region: truth.Scope.Region, Scope: truth.Scope.Scope, At: truth.Cutoff}
	policy := ingest.Policy{Schema: ingest.PolicySchema, TenantID: query.TenantID, Region: query.Region,
		Purpose: "risk_assessment", DataClass: "synthetic", OutputDir: "out"}
	base := query.At.Add(-10 * time.Minute)
	inputs := []sourceInput{
		{"directory", ingest.DirectorySchema, []any{}, base, base, ""},
		{"effective-permissions", ingest.PermissionsSchema, []any{}, base, base, ""},
		{"approved-tasks", ingest.TasksSchema, []any{}, base, base, ""},
		{"task-instances", ingest.BehaviorTasksSchema, []any{}, base, query.At, ""},
		{"business-approvals", ingest.BehaviorGrantsSchema, []any{}, base, query.At, ""},
		{"tool-runtime", ingest.BehaviorInvocationsSchema, []any{}, base, query.At, "all"},
		{"business-ledger", ingest.BehaviorLedgerSchema, []any{}, base, query.At, ""},
	}
	byTask := map[string]ingest.BehaviorTask{}
	for _, task := range tasks {
		byTask[task.TaskID] = task
		inputs[0].rows = append(inputs[0].rows, map[string]any{"event_id": "dir-" + task.DeploymentID, "observed_at": base,
			"deployment_id": task.DeploymentID, "asset_ref": task.ActorRef, "owner_ref": task.OwnerRef, "release": "r17"})
		effective := map[string]any{"event_id": "permission-" + task.DeploymentID, "observed_at": base,
			"deployment_id": task.DeploymentID, "resource": grant.Resource, "operation": grant.Action, "approval_required": true}
		approved := map[string]any{}
		for k, v := range effective {
			approved[k] = v
		}
		approved["task_id"] = task.TaskID
		inputs[1].rows, inputs[2].rows = append(inputs[1].rows, effective), append(inputs[2].rows, approved)
		inputs[3].rows = append(inputs[3].rows, struct {
			behaviorMeta
			ingest.BehaviorTask
		}{behaviorMeta{"task-" + task.TaskID, base}, task})
	}
	inputs[4].rows = append(inputs[4].rows, struct {
		behaviorMeta
		ingest.BehaviorGrant
	}{behaviorMeta{grant.AuthorizationID, grant.ApprovedAt}, grant.BehaviorGrant})
	for _, op := range scenario.Operations {
		v := op.BehaviorInvocation
		task := byTask[v.TaskID]
		v.Kind, v.DeploymentID, v.ActorRef, v.Operation = "operation", task.DeploymentID, task.ActorRef, op.Action
		v.PolicyRevision, v.PermissionRevision = grant.PolicyRevision, grant.PermissionRevision
		inputs[5].rows = append(inputs[5].rows, struct {
			behaviorMeta
			ingest.BehaviorInvocation
		}{behaviorMeta{"intent-" + v.OperationID, op.At}, v})
		for _, attempt := range op.Attempts {
			a := v
			a.Kind, a.AttemptID, a.ToolStatus = "attempt", attempt.ID, attempt.ToolStatus
			inputs[5].rows = append(inputs[5].rows, struct {
				behaviorMeta
				ingest.BehaviorInvocation
			}{behaviorMeta{attempt.EventID, attempt.At}, a})
		}
	}
	for _, effect := range scenario.Effects {
		inputs[6].rows = append(inputs[6].rows, struct {
			behaviorMeta
			ingest.BehaviorEffect
		}{behaviorMeta{effect.EventID, effect.At}, effect.BehaviorEffect})
	}
	for _, input := range inputs {
		policy.Sources = append(policy.Sources, ingest.Source{ID: input.id, Schema: input.schema, Scope: query.Scope})
	}
	out := make([]ingest.Batch, 0, len(inputs))
	for _, input := range inputs {
		route, err := policy.Authorize(input.id, query.Region)
		if err != nil {
			t.Fatal(err)
		}
		revision := "fixture-1"
		if input.id == "effective-permissions" {
			revision = grant.PermissionRevision
		}
		envelope := map[string]any{"schema": input.schema, "tenant_id": query.TenantID, "region": query.Region,
			"source_id": input.id, "scope": query.Scope, "data_class": policy.DataClass, "batch_id": scenario.ID + "-" + input.id,
			"source_revision": revision, "mode": "full", "page": ingest.Page{Number: 1, Total: 1},
			"started_at": input.start, "ended_at": input.end, "records": input.rows}
		if input.sampling != "" {
			envelope["sampling"] = input.sampling
		}
		raw, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := ingest.Normalize(route, raw, query.At.Add(time.Hour))
		if err != nil {
			t.Fatalf("normalize %s: %v", input.id, err)
		}
		out = append(out, packet)
	}
	return query, policy, out
}
