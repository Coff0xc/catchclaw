package stream

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func TestRefundFirstPageCitations(t *testing.T) {
	type citation = verification.BehaviorCitation
	var timeline []citation
	for i := range 51 {
		timeline = append(timeline, citation{ObservationRef: fmt.Sprintf("time-%02d", 50-i), SourceRunRef: "run-1", Revision: "1"})
	}
	// A repeated observation from a different source or revision remains
	// independent evidence. The identical triple must never consume a slot.
	a, b := timeline[0], timeline[0]
	a.SourceRunRef = "run-2"
	b.Revision = "2"
	for _, tc := range []struct {
		name        string
		count       int
		extra, want []citation
		more        bool
	}{
		{"unchanged", 50, []citation{timeline[4]}, timeline[:50], false},
		{"exact", 49, []citation{a, a, timeline[0]}, append(slices.Clone(timeline[:49]), a), false},
		{"overflow", 49, []citation{a, a, b}, append(slices.Clone(timeline[:49]), a), true},
		{"extra_after_last", 50, []citation{timeline[0], b}, timeline[:50], true},
		{"timeline_overflow", 51, []citation{a}, timeline[:50], true},
		{"distinct_triples", 1, []citation{a, timeline[0], b}, []citation{timeline[0], a, b}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := verification.BehaviorReport{Schema: verification.BehaviorReportSchema, RootTaskID: "task",
				Timeline: []verification.BehaviorTimelineItem{{Citations: timeline[:tc.count]}, {Citations: timeline[:1]}},
				Findings: []verification.BehaviorFinding{{Control: "a", Citations: tc.extra}, {Control: "b", Citations: tc.extra}}}
			digest, err := evidence.HashValue(r)
			if err != nil {
				t.Fatal(err)
			}
			want := Page{Schema: "catchclaw.refund-stream-page/v1", RootTaskID: "task", Evidence: tc.want, MoreEvidence: tc.more, FullReportDigest: digest}
			expected, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			for _, reuse := range []bool{false, true} {
				got, err := (Snapshot{Report: r}).firstPage(nil, reuse)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(got)
				if err != nil || !bytes.Equal(raw, expected) {
					t.Fatalf("citation boundary mismatch: count=%d more=%t reuse=%t", len(got.Evidence), got.MoreEvidence, reuse)
				}
			}
		})
	}
}

// Build the old timeline-only projection with its original valid header,
// segment and page checksums. A damaged catalog would not exercise the gate.
func TestRefundFirstPageLegacyCheckpoint(t *testing.T) {
	ctx := t.Context()
	at := time.Unix(200, 0).UTC()
	scope := ingest.Scope{Environment: "test", Connector: "local"}
	src := ingest.Source{ID: "attempts", Schema: ingest.BehaviorInvocationsSchema, Scope: scope}
	policy := ingest.Policy{Schema: ingest.PolicySchema, TenantID: "synthetic", Region: "eu-demo", Purpose: "risk_assessment", DataClass: "synthetic", Sources: []ingest.Source{src}}
	path := filepath.Join(t.TempDir(), "legacy.db")
	s, err := Open(path, policy, scope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	input, err := json.Marshal(map[string]any{
		"schema": src.Schema, "tenant_id": policy.TenantID, "region": policy.Region, "source_id": src.ID, "scope": scope,
		"data_class": "synthetic", "source_revision": "1", "batch_id": "test", "mode": "full", "ended_at": at, "sampling": "all",
		"page": ingest.Page{Number: 1, Total: 1},
		"records": []any{map[string]any{"event_id": "orphan", "observed_at": at, "kind": "attempt", "task_id": "T", "operation_id": "O", "attempt_id": "A",
			"actor_ref": "agent", "deployment_id": "local", "tool_status": "succeeded", "resource": "order", "operation": "refund", "object_ref": "one"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	route, err := policy.Authorize(src.ID, policy.Region)
	if err != nil {
		t.Fatal(err)
	}
	original, err := ingest.Normalize(route, input, at)
	if err != nil {
		t.Fatal(err)
	}
	want := verification.BehaviorCitation{ObservationRef: original.Observations[0].ID, SourceRunRef: original.Run.RunID, Revision: "1"}
	if _, err := s.Append(src.ID, input, at); err != nil {
		t.Fatal(err)
	}
	snap, err := s.Query(ctx, "T", at, at, true)
	if err != nil || len(snap.Report.Timeline) != 0 || !slices.Contains(snap.Report.ReasonCodes, "attempt_operation_missing") {
		t.Fatal("expected a standalone orphan finding", err)
	}
	old, err := snap.FirstPage()
	if err != nil {
		t.Fatal(err)
	}
	old.ComparedFullReplay = false
	old.Evidence = []verification.BehaviorCitation{}
	old.MoreEvidence = false
	if err := s.db.Update(func(tx *bolt.Tx) error {
		c := checkpointCatalog{Schema: "catchclaw.refund-checkpoint/v1", PageSchema: firstPageSchema, ReportSchema: verification.BehaviorReportSchema,
			Rules: verification.BehaviorRuleRevision, Policy: s.identity, Scope: scope, Region: policy.Region, TenantID: policy.TenantID,
			At: at, KnownAt: at, Transaction: tx.ID(), Generation: snap.Generation, Tasks: 1}
		_, coverage, err := s.checkpointCoverage(ctx, tx, c.Generation, at, at)
		if err != nil {
			return err
		}
		c.Coverage = coverage
		pack := pagePacker{catalog: &c, sources: map[pageSource]uint32{}}
		if err := pack.add(old); err != nil {
			return err
		}
		pack.flush()
		before, ok := c.lookup(pack.segments[0], c.Segments[0], relation('t', "T"), "T")
		if !ok || len(before.Evidence) != 0 || before.MoreEvidence {
			return fmt.Errorf("invalid legacy fixture")
		}
		header, err := c.encode()
		if err != nil {
			return err
		}
		return pack.commit(ctx, tx, header)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	check := func(reader *Store, wantHit bool) {
		t.Helper()
		if ready, err := reader.PrepareCheckpoint(ctx, at, at); err != nil || ready != wantHit {
			t.Fatal("wrong checkpoint eligibility", ready, err)
		}
		var timing QueryTiming
		got, err := reader.CheckpointPage(ctx, "T", at, at, QueryOptions{Timing: &timing})
		if err != nil || (timing.Path == "checkpoint") != wantHit || !slices.Equal(got.Evidence, []verification.BehaviorCitation{want}) ||
			got.MoreEvidence || got.FullReportDigest != old.FullReportDigest || got.Generation != snap.Generation {
			t.Fatal("incomplete legacy evidence or unexpected rebuild", timing.Path, err)
		}
	}
	current, err := OpenForTaskIndex(path, policy, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	check(current, false)
	if _, err := current.RepackCheckpoint(ctx, at, at); err == nil {
		t.Fatal("repack promoted an incompatible view")
	}
	if _, err := current.BuildCheckpoint(ctx, at, at); err != nil {
		t.Fatal(err)
	}
	if err := current.Close(); err != nil {
		t.Fatal(err)
	}
	cold, err := Open(path, policy, scope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cold.Close()
	check(cold, true)
}
