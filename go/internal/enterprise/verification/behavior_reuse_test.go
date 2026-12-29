package verification

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

func TestBehaviorReuseKeepsAttemptTimeAndIdentity(t *testing.T) {
	truth := readRefundTruth(t)
	t.Run("later task revision", func(t *testing.T) {
		scenario := truth.Cases[1]
		scenario.Operations = slices.Clone(scenario.Operations)
		later := &scenario.Operations[1]
		later.Attempts = slices.Clone(later.Attempts)
		later.Attempts[0].At = later.Attempts[0].At.Add(time.Minute)
		query, policy, batches := makeTruthInputs(t, truth, scenario)
		revised := truth.DefaultTasks[0]
		revised.ActorRef = "agent:replacement"
		changeAt := later.Attempts[0].At.Add(-30 * time.Second)
		update := behaviorHistoricalBatch(t, query, policy, "task-instances", ingest.BehaviorTasksSchema, query.At, []any{struct {
			behaviorMeta
			ingest.BehaviorTask
		}{behaviorMeta{"changed-task", changeAt}, revised}})
		report := analyzeTruth(t, query, policy, append(batches, update), time.Time{})
		assertSingleDelegationMismatch(t, report, later.Attempts[0].ID)
	})
	t.Run("different actor at same time", func(t *testing.T) {
		scenario := truth.Cases[1]
		query, policy, batches := makeTruthInputs(t, truth, scenario)
		for i := range batches {
			if batches[i].Run.Format != ingest.BehaviorInvocationsSchema {
				continue
			}
			var rows []any
			for _, observation := range batches[i].Observations {
				var value ingest.BehaviorInvocation
				if err := ingest.DecodeDocument(observation.Facts, &value); err != nil {
					t.Fatal(err)
				}
				if value.OperationID == scenario.Operations[1].OperationID {
					value.ActorRef = "agent:replacement"
				}
				rows = append(rows, struct {
					behaviorMeta
					ingest.BehaviorInvocation
				}{behaviorMeta{observation.ExternalEventID, *observation.ObservedAt}, value})
			}
			batches[i] = behaviorReuseBatch(t, query, policy, "tool-runtime", ingest.BehaviorInvocationsSchema, "changed-invocations", "all", rows)
		}
		report := analyzeTruth(t, query, policy, batches, time.Time{})
		assertSingleDelegationMismatch(t, report, scenario.Operations[1].Attempts[0].ID)
	})
}

func assertSingleDelegationMismatch(t *testing.T, report BehaviorReport, attemptID string) {
	t.Helper()
	var subjects []string
	for _, finding := range report.Findings {
		if finding.Reason == "delegation_subject_mismatch" {
			subjects = append(subjects, finding.Subject)
		}
	}
	if report.Decision != "violated" || report.AttemptCount != 2 || !slices.Equal(subjects, []string{attemptID}) {
		t.Fatalf("attempt identities or historical delegation were merged: %s, %v", report.Decision, subjects)
	}
}

func TestBehaviorReuseRetainsDistinctConflictingCitations(t *testing.T) {
	truth := readRefundTruth(t)
	query, policy, batches := makeTruthInputs(t, truth, truth.Cases[0])
	grant := truth.DefaultAuthorization
	grant.Decision, grant.Operation = "approved", grant.Action
	row := func(value ingest.BehaviorGrant) []any {
		return []any{struct {
			behaviorMeta
			ingest.BehaviorGrant
		}{behaviorMeta{grant.AuthorizationID, grant.ApprovedAt}, value}}
	}
	duplicate := behaviorReuseBatch(t, query, policy, "business-approvals", ingest.BehaviorGrantsSchema, "same-approval", "", row(grant.BehaviorGrant))
	other := grant.BehaviorGrant
	limit := *other.LimitMinor + 100
	other.LimitMinor = &limit
	conflict := behaviorReuseBatch(t, query, policy, "business-approvals", ingest.BehaviorGrantsSchema, "conflicting-approval", "", row(other))
	var original ingest.Observation
	for _, batch := range batches {
		if batch.Run.Format == ingest.BehaviorGrantsSchema {
			original = batch.Observations[0]
		}
	}
	if original.ID != duplicate.Observations[0].ID || original.ID != conflict.Observations[0].ID ||
		original.SourceRunID == duplicate.Run.RunID || bytes.Equal(original.Facts, conflict.Observations[0].Facts) {
		t.Fatal("fixture did not retain one identity across distinct source-run citations")
	}
	batches = append(batches, duplicate, conflict, duplicate)
	report := analyzeTruth(t, query, policy, batches, time.Time{})
	findings := 0
	for _, finding := range report.Findings {
		if finding.Control != "authorization" || finding.Reason != "authorization_identity_conflict" {
			continue
		}
		findings++
		var runs []string
		for _, citation := range finding.Citations {
			if citation.ObservationRef == original.ID {
				runs = append(runs, citation.SourceRunRef)
			}
		}
		want := []string{original.SourceRunID, duplicate.Run.RunID, conflict.Run.RunID}
		slices.Sort(want)
		if !slices.Equal(runs, want) {
			t.Fatalf("distinct grant citations lost or repeated: %v", runs)
		}
	}
	if findings != report.AttemptCount || findings != 3 || report.Decision != "unknown" || report.GrossMinor != nil {
		t.Fatalf("conflicting approval reused as a confirmed grant: %s, findings=%d", report.Decision, findings)
	}
	// A reversed arrival order and another repeated batch must yield the same
	// complete report, including all source-run evidence and unknown totals.
	before, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(batches)
	after, err := json.Marshal(analyzeTruth(t, query, policy, batches, time.Time{}))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("complete report differs after reordering repeated evidence: %v", err)
	}
}

func behaviorReuseBatch(t *testing.T, query inventory.Query, policy ingest.Policy, source, schema, id, sampling string, rows []any) ingest.Batch {
	t.Helper()
	route, err := policy.Authorize(source, query.Region)
	if err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"schema": schema, "tenant_id": query.TenantID, "region": query.Region,
		"source_id": source, "scope": query.Scope, "data_class": "synthetic", "batch_id": id,
		"source_revision": "fixture-1", "mode": "full", "page": ingest.Page{Number: 1, Total: 1},
		"started_at": query.At.Add(-10 * time.Minute), "ended_at": query.At, "records": rows}
	if sampling != "" {
		input["sampling"] = sampling
	}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := ingest.Normalize(route, raw, query.At.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return batch
}
