package crossplatform_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	cp "github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
)

type row = map[string]any

func when(minute int) time.Time {
	return time.Date(2026, 12, 20, 10, minute, 0, 0, time.UTC)
}

type fixture struct {
	policy   ingest.Policy
	set      cp.MappingSet
	query    cp.Query
	snapshot runtimeview.Snapshot
	records  map[string][]row
}

func testFixture() *fixture {
	f := &fixture{
		policy:   ingest.Policy{Schema: ingest.PolicySchema, TenantID: "demo-eu", Region: "eu-demo", Purpose: ingest.RuntimePurpose, DataClass: "synthetic"},
		set:      cp.MappingSet{Schema: cp.MappingSchema, TenantID: "demo-eu", Region: "eu-demo", RootTaskID: "enterprise-17"},
		query:    cp.Query{TenantID: "demo-eu", Region: "eu-demo", RootTaskID: "enterprise-17", At: when(5), KnownAt: when(10)},
		snapshot: runtimeview.Snapshot{TenantID: "demo-eu", Region: "eu-demo", CapturedAt: when(30), Complete: true},
		records:  map[string][]row{},
	}
	for _, prefix := range []string{"a", "b"} {
		scope := ingest.Scope{Environment: "prod-sim", Connector: "agent-" + prefix}
		point := cp.Endpoint{Scope: scope, TaskSourceID: prefix + "-tasks", InvocationSourceID: prefix + "-calls", OutcomeSourceID: prefix + "-outcomes"}
		f.set.Required = append(f.set.Required, point)
		f.set.Mappings = append(f.set.Mappings, cp.Mapping{Endpoint: point, NativeTaskID: "native-17", ProofRef: "order-" + prefix, Revision: 1,
			ValidFrom: when(-1), ValidUntil: when(60), KnownAt: when(0)})
		for _, source := range []ingest.Source{
			{ID: point.TaskSourceID, Schema: ingest.BehaviorTasksSchema, Scope: scope, AuthorityRef: "task-owner"},
			{ID: point.InvocationSourceID, Schema: ingest.BehaviorInvocationsSchema, Scope: scope, AuthorityRef: "tool-owner"},
			{ID: point.OutcomeSourceID, Schema: ingest.BehaviorLedgerSchema, Scope: scope, AuthorityRef: "book-owner"},
		} {
			f.policy.Sources = append(f.policy.Sources, source)
			f.snapshot.Sources = append(f.snapshot.Sources, runtimeview.SourceState{SourceID: source.ID, Scope: scope, Active: true})
		}
		// Even the external event IDs, task names, actor, operation, attempt,
		// target and transaction are deliberately identical across platforms.
		f.records[point.TaskSourceID] = []row{
			{"event_id": "root", "observed_at": when(0), "task_id": "native-17", "actor_ref": "planner", "deployment_id": "dep-root"},
			{"event_id": "child", "observed_at": when(1), "task_id": "worker-17", "parent_task_id": "native-17", "delegator_ref": "planner", "actor_ref": "worker", "deployment_id": "dep-worker"},
		}
		f.records[point.InvocationSourceID] = []row{
			{"event_id": "plan", "observed_at": when(1), "task_id": "worker-17", "deployment_id": "dep-worker", "actor_ref": "worker",
				"resource": "order", "operation": "refund", "object_ref": "obj-1", "operation_id": "op-1", "kind": "operation"},
			{"event_id": "call", "observed_at": when(2), "task_id": "worker-17", "deployment_id": "dep-worker", "actor_ref": "worker",
				"resource": "order", "operation": "refund", "object_ref": "obj-1", "operation_id": "op-1", "kind": "attempt", "attempt_id": "call-1", "tool_status": "succeeded"},
		}
		f.records[point.OutcomeSourceID] = []row{
			{"event_id": "receipt", "observed_at": when(3), "status": "settled", "object_ref": "obj-1", "operation_id": "op-1", "attempt_id": "call-1",
				"transaction_id": "tx-1", "currency": "CNY", "amount_minor": 5000, "fields": []string{"amount"}},
		}
	}
	return f
}

func (f *fixture) receive(t *testing.T, id string, at time.Time, revision string, rows []row) {
	t.Helper()
	for i, s := range f.policy.Sources {
		if s.ID != id {
			continue
		}
		state := &f.snapshot.Sources[i]
		state.LastReceivedAt = at
		state.LastSequence++
		document := row{
			"schema": s.Schema, "tenant_id": f.policy.TenantID, "region": f.policy.Region, "scope": s.Scope, "source_id": id,
			"batch_id": fmt.Sprintf("%s-%d", id, state.LastSequence), "mode": "delta", "source_revision": revision,
			"page": ingest.Page{Number: 1, Total: 1}, "data_class": "synthetic", "records": rows, "started_at": when(0), "ended_at": when(5),
		}
		if s.Schema == ingest.BehaviorInvocationsSchema || s.Schema == ingest.ToolCallsSchema {
			document["sampling"] = "all"
		}
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		route, err := f.policy.AuthorizeRuntime(id, f.policy.Region)
		if err != nil {
			t.Fatal(err)
		}
		batch, err := ingest.NormalizeRuntime(route, raw, at)
		if err != nil {
			t.Fatalf("normalizing %s: %v", id, err)
		}
		f.snapshot.Batches = append(f.snapshot.Batches, runtimeview.ReceivedBatch{Sequence: state.LastSequence, ReceivedAt: at, Batch: batch})
		f.snapshot.Generation++
		return
	}
	t.Fatal("unknown fixture source")
}

func (f *fixture) load(t *testing.T) {
	t.Helper()
	for _, s := range f.policy.Sources {
		f.receive(t, s.ID, when(6), "v1", f.records[s.ID])
	}
	if err := f.snapshot.Validate(f.policy); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) evaluate(t *testing.T) cp.Report {
	t.Helper()
	r, err := cp.Evaluate(f.snapshot, f.policy, f.set, f.query)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
