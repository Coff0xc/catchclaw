package runtimeview

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func receivedFixture(t *testing.T) (Snapshot, ingest.Policy) {
	t.Helper()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	scope := ingest.Scope{Environment: "sim", Connector: "agent-a"}
	policy := ingest.Policy{
		Schema: ingest.PolicySchema, TenantID: "fixture", Region: "region-a",
		Purpose: ingest.RuntimePurpose, DataClass: "synthetic", OutputDir: "unused",
		Sources: []ingest.Source{{ID: "tasks", AuthorityRef: "task-owner", Schema: ingest.BehaviorTasksSchema, Scope: scope}},
	}
	raw, err := json.Marshal(map[string]any{
		"schema": ingest.BehaviorTasksSchema, "tenant_id": policy.TenantID, "region": policy.Region,
		"scope": scope, "source_id": "tasks", "source_revision": "task-v1", "data_class": "synthetic", "mode": "full",
		"batch_id": "b1", "started_at": now.Add(-time.Minute), "ended_at": now.Add(-time.Second),
		"page": ingest.Page{Number: 1, Total: 1},
		"records": []map[string]any{{
			"event_id": "event-a", "task_id": "task-a", "deployment_id": "deployment-a",
			"actor_ref": "agent-a", "observed_at": now.Add(-2 * time.Second),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	route, err := policy.AuthorizeRuntime("tasks", policy.Region)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := ingest.NormalizeRuntime(route, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := Snapshot{
		TenantID: policy.TenantID, Region: policy.Region, CapturedAt: now, Generation: 2, Complete: true,
		Batches: []ReceivedBatch{{Sequence: 1, ReceivedAt: now, Batch: batch}},
		Sources: []SourceState{{SourceID: "tasks", Scope: scope, Active: true, LastSequence: 1, LastReceivedAt: now}},
	}
	return snapshot, policy
}

func TestReceiverSnapshotBindsScopeAndReceiptTime(t *testing.T) {
	snapshot, policy := receivedFixture(t)
	if err := snapshot.Validate(policy); err != nil {
		t.Fatal(err)
	}
	state, ok := snapshot.Source("tasks")
	if !ok || state.LastSequence != 1 || !state.Active {
		t.Fatal("missing source evidence")
	}
	if _, ok := snapshot.Source("unregistered"); ok {
		t.Fatal("selected unregistered source")
	}
	changes := []struct {
		name string
		edit func(*Snapshot)
	}{
		{"tenant", func(s *Snapshot) { s.TenantID = "other" }},
		{"source_scope", func(s *Snapshot) { s.Sources[0].Scope.Connector = "other" }},
		{"source_missing", func(s *Snapshot) { s.Sources = nil }},
		{"source_duplicate", func(s *Snapshot) { s.Sources = append(s.Sources, s.Sources[0]) }},
		{"sequence_ahead", func(s *Snapshot) { s.Batches[0].Sequence++ }},
		{"receipt_future", func(s *Snapshot) { s.Batches[0].ReceivedAt = s.CapturedAt.Add(time.Second) }},
		{"false_knowledge", func(s *Snapshot) { s.Batches[0].Batch.Observations[0].IngestedAt = s.CapturedAt.Add(-time.Hour) }},
		{"wrong_purpose", func(s *Snapshot) { s.Batches[0].Batch.Run.Purpose = "risk_assessment" }},
		{"wrong_schema", func(s *Snapshot) { s.Batches[0].Batch.Run.Format = ingest.DirectorySchema }},
		{"observation_scope", func(s *Snapshot) { s.Batches[0].Batch.Observations[0].Scope.Connector = "other" }},
		{"observation_digest", func(s *Snapshot) { s.Batches[0].Batch.Observations[0].ID = "not-a-hash" }},
		{"duplicate_receipt", func(s *Snapshot) { s.Batches = append(s.Batches, s.Batches[0]) }},
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			view, policy := receivedFixture(t)
			tc.edit(&view)
			if err := view.Validate(policy); err == nil {
				t.Fatal("accepted inconsistent receiver evidence")
			}
		})
	}
	snapshot.Sources = append(snapshot.Sources, snapshot.Sources[0])
	if _, ok := snapshot.Source("tasks"); ok {
		t.Fatal("selected ambiguous source")
	}
}

func TestBoundedOrInactiveSnapshotCannotClaimFullSourceHistory(t *testing.T) {
	s, p := receivedFixture(t)
	s.Batches = nil
	if err := s.Validate(p); err == nil {
		t.Fatal("claimed completeness with missing active history")
	}
	s.Complete = false
	if err := s.Validate(p); err != nil {
		t.Fatal("bounded extraction must remain representable", err)
	}
	s.Complete, s.Sources[0].Active = true, false
	if err := s.Validate(p); err != nil {
		t.Fatal("withdrawn source may omit its internal history", err)
	}
}
