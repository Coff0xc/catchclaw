package stream

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	bolt "go.etcd.io/bbolt"
)

func visibilityRefund(t *testing.T) *Store {
	t.Helper()
	s, _ := visibilityStore(t, 128)
	at := func(sec int64) time.Time { return time.Unix(sec, 0).UTC() }
	source := func(index int, batch string, known int64, rows ...map[string]any) Export {
		src := s.policy.Sources[index]
		doc := map[string]any{"schema": src.Schema, "source_id": src.ID, "scope": s.scope, "tenant_id": s.policy.TenantID,
			"region": s.policy.Region, "data_class": "synthetic", "batch_id": batch, "source_revision": "1", "mode": "full",
			"page": ingest.Page{Number: 1, Total: 1}, "started_at": at(140), "ended_at": at(known), "records": rows}
		if src.Schema == ingest.BehaviorInvocationsSchema {
			doc["sampling"] = "all"
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return Export{Source: src.ID, Data: raw}
	}
	activity := func(kind string, sec int64) map[string]any {
		row := map[string]any{"event_id": kind, "observed_at": at(sec), "task_id": "refund", "kind": kind, "actor_ref": "agent",
			"deployment_id": "local", "operation": "refund", "operation_id": "op", "resource": "payment", "object_ref": "order", "authorization_id": "grant"}
		if kind == "attempt" {
			row["attempt_id"] = "attempt"
			row["tool_status"] = "succeeded"
		}
		return row
	}
	initial := []Export{
		source(0, "root", 200, map[string]any{"event_id": "root", "observed_at": at(145), "task_id": "refund", "deployment_id": "local", "actor_ref": "agent"}),
		source(1, "approval", 200, map[string]any{"event_id": "approval", "observed_at": at(150), "task_id": "refund",
			"authorization_id": "grant", "decision": "approved", "reviewer_ref": "local-reviewer", "resource": "payment", "operation": "refund",
			"object_ref": "order", "fields": []string{"amount"}, "currency": "USD", "limit_minor": 500, "valid_from": at(150), "valid_until": at(300)}),
		source(2, "attempts", 200, activity("operation", 155), activity("attempt", 165)),
		source(3, "effect", 200, map[string]any{"event_id": "effect", "observed_at": at(170), "task_id": "refund", "operation_id": "op",
			"attempt_id": "attempt", "transaction_id": "txn", "status": "settled", "object_ref": "order", "currency": "USD", "amount_minor": 100, "fields": []string{"amount"}}),
	}
	if _, err := s.AppendBatch(initial, at(200)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BuildTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	late := source(1, "withdrawal", 240, map[string]any{"event_id": "withdrawal", "observed_at": at(160),
		"task_id": "refund", "authorization_id": "grant", "decision": "revoked"})
	if _, err := s.Append(late.Source, late.Data, at(240)); err != nil {
		t.Fatal(err)
	}
	for _, item := range []SourceSignal{
		{SourceID: "ledger", State: "reconciled", At: at(180), KnownAt: at(230), EvidenceRef: "restored"},
		{SourceID: "ledger", State: "gap", At: at(175), KnownAt: at(210), EvidenceRef: "missing"},
	} {
		if _, err := s.Mark(item); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// Rebuild a report from every visible observation under the original
// chronological directory, independently of the dynamic source window.
func referenceVisibility(ctx context.Context, s *Store, at, known time.Time) (Snapshot, error) {
	var want Snapshot
	err := s.db.View(func(tx *bolt.Tx) error {
		generation := tx.Bucket(metaBucket).Sequence()
		v, err := s.readVisibleRuns(ctx, tx, generation, sortableTime(known))
		if err != nil {
			return err
		}
		if err := loadReplay(ctx, tx, v.batches, v.positions, true); err != nil {
			return err
		}
		q := inventory.Query{TenantID: s.policy.TenantID, Region: s.policy.Region, Scope: s.scope, At: at}
		report, err := verification.AnalyzeBehavior(ctx, q, known, "refund", s.policy, v.batches)
		if err != nil {
			return err
		}
		gaps, err := s.activeGaps(ctx, tx, at, known)
		if err != nil {
			return err
		}
		decision := report.Decision
		if len(gaps) != 0 && decision == "satisfied" {
			decision = "unknown"
		}
		want = Snapshot{Generation: generation, Decision: decision, Report: report, Gaps: gaps, ComparedFullReplay: true}
		return nil
	})
	return want, err
}

func checkVisibilityReplay(ctx context.Context, s *Store, at, known time.Time) error {
	reference, err := referenceVisibility(ctx, s, at, known)
	if err != nil {
		return err
	}
	want, err := json.Marshal(reference.Report)
	if err != nil {
		return err
	}
	var selected int
	for _, eventOnly := range []bool{true, false} {
		got, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{EventOnly: eventOnly, CompareFull: true})
		if err != nil {
			return err
		}
		if eventOnly {
			selected = got.SelectedFacts
		}
		raw, err := json.Marshal(got.Report)
		if err != nil || !bytes.Equal(raw, want) || !got.ComparedFullReplay || got.Generation != reference.Generation ||
			got.SelectedFacts != selected || !slices.Equal(got.Gaps, reference.Gaps) || got.Decision != reference.Decision {
			return fmt.Errorf("different event or full report at %s/%s", at, known)
		}
	}
	page, err := s.PageWithReuse(ctx, "refund", at, known, QueryOptions{CompareFull: true})
	if err != nil {
		return err
	}
	expected, err := reference.FirstPage()
	if err != nil {
		return err
	}
	a, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	b, err := json.Marshal(page)
	if err != nil || !bytes.Equal(a, b) {
		return fmt.Errorf("different first page at %s/%s", at, known)
	}
	revoked := !at.Before(time.Unix(165, 0)) && !known.Before(time.Unix(240, 0))
	gap := !at.Before(time.Unix(175, 0)) && !known.Before(time.Unix(210, 0)) && (at.Before(time.Unix(180, 0)) || known.Before(time.Unix(230, 0)))
	if slices.Contains(page.ReasonCodes, "authorization_revoked_at_attempt") != revoked || (len(page.CoverageGaps) > 0) != gap {
		return fmt.Errorf("wrong withdrawal or source gap at %s/%s", at, known)
	}
	return nil
}

func TestRefundVisibilityReplay(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	for _, event := range []int64{159, 165, 177, 190} {
		for _, known := range []int64{200, 209, 210, 229, 230, 239, 240, 241, 239, 200} {
			if err := checkVisibilityReplay(ctx, s, time.Unix(event, 0).UTC(), time.Unix(known, 0).UTC()); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Exact repeats may reuse the verified tail. Equivalent source clock
	// intervals still get their own knowledge-specific tail and gap checks.
	for i, known := range []int64{240, 240, 241, 241, 240} {
		now := time.Unix(known, 0).UTC()
		var timing QueryTiming
		if _, err := s.PageWithReuse(ctx, "refund", time.Unix(190, 0).UTC(), now, QueryOptions{Timing: &timing}); err != nil {
			t.Fatal(err)
		}
		if timing.Path != "tail" || timing.TailState != []string{"load", "reuse", "load", "reuse", "load"}[i] {
			t.Fatal("unexpected tail scope", i, timing)
		}
	}
	var group sync.WaitGroup
	var failures [20]error
	for i := range failures {
		group.Go(func() {
			at := time.Unix(190, 0).UTC()
			known := time.Unix([]int64{200, 210, 230, 240}[i%4], int64(i)).UTC()
			failures[i] = checkVisibilityReplay(ctx, s, at, known)
		})
	}
	group.Wait()
	for _, err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestRefundVisibilityCallerOwnsCoverage(t *testing.T) {
	s, at := visibilityStore(t, 428)
	snap, err := s.Query(t.Context(), "synthetic-0000", at, at, false)
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	for _, c := range snap.Report.Coverage {
		if c.WindowStart != nil && c.LastComplete != nil {
			*c.WindowStart = at.Add(-time.Hour)
			*c.LastComplete = at.Add(-time.Minute)
			changed = true
		}
	}
	if !changed {
		t.Fatal("expected source timestamps")
	}
	visibilityAt(t, s, at.Add(1))
	visibilityAt(t, s, at.Add(-1))
}
