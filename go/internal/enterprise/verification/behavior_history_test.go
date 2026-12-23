package verification

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

func TestBehaviorHistoryIndexMatchesAllRefundLabels(t *testing.T) {
	truth := readRefundTruth(t)
	for _, scenario := range truth.Cases {
		t.Run(scenario.ID, func(t *testing.T) {
			query, policy, batch := makeTruthInputs(t, truth, scenario)
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			for _, item := range batch {
				if _, _, err := ingest.Publish(root, item); err != nil {
					t.Fatal(err)
				}
			}
			later := query.At.Add(time.Minute)
			future := behaviorHistoricalBatch(t, query, policy, "business-ledger", ingest.BehaviorLedgerSchema, later, []any{})
			if _, _, err := ingest.Publish(root, future); err != nil {
				t.Fatal(err)
			}
			report, stats := compareBehaviorStorage(t, root, query, policy, query.At)
			if stats.Candidates != 7 || stats.Packets != 8 {
				t.Fatalf("unexpected historical selection: %+v", stats)
			}
			assertTruth(t, scenario.Expect, report)

			// Knowledge can arrive after occurrence. Both read paths still
			// apply source visibility at knownAt and business time at query.At.
			earlier := query
			earlier.At = query.At.Add(-5 * time.Minute)
			compareBehaviorStorage(t, root, earlier, policy, query.At)
		})
	}
}

func TestBehaviorHistoryIndexKeepsDelayedRevocation(t *testing.T) {
	truth := readRefundTruth(t)
	query, policy, batches := makeTruthInputs(t, truth, truth.Cases[0])
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, batch := range batches {
		if _, _, err := ingest.Publish(root, batch); err != nil {
			t.Fatal(err)
		}
	}
	later := query.At.Add(time.Minute)
	revocation := behaviorHistoricalBatch(t, query, policy, "business-approvals", ingest.BehaviorGrantsSchema, later, []any{
		map[string]any{"event_id": "delayed-revocation", "observed_at": query.At.Add(-9*time.Minute - 30*time.Second),
			"authorization_id": truth.DefaultAuthorization.AuthorizationID, "task_id": "T-17", "decision": "revoked", "fields": nil},
	})
	if _, _, err := ingest.Publish(root, revocation); err != nil {
		t.Fatal(err)
	}
	before, old := compareBehaviorStorage(t, root, query, policy, query.At)
	after, current := compareBehaviorStorage(t, root, query, policy, later)
	if before.Decision != "satisfied" || after.Decision != "violated" || old.Candidates+1 != current.Candidates {
		t.Fatalf("delayed revocation did not invalidate the task: %s/%s, %+v/%+v", before.Decision, after.Decision, old, current)
	}
}

func behaviorHistoricalBatch(t *testing.T, query inventory.Query, policy ingest.Policy, source, schema string, knownAt time.Time, rows []any) ingest.Batch {
	t.Helper()
	route, err := policy.Authorize(source, query.Region)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"schema": schema, "tenant_id": query.TenantID,
		"region": query.Region, "source_id": source, "scope": query.Scope, "data_class": "synthetic",
		"batch_id": "later-" + source, "source_revision": "fixture-2", "mode": "full",
		"page": ingest.Page{Number: 1, Total: 1}, "started_at": query.At, "ended_at": knownAt, "records": rows})
	if err != nil {
		t.Fatal(err)
	}
	result, err := ingest.Normalize(route, raw, knownAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func compareBehaviorStorage(t *testing.T, root *os.Root, query inventory.Query, policy ingest.Policy, knownAt time.Time) (BehaviorReport, ingest.PacketSelection) {
	t.Helper()
	indexed, stats, err := ingest.LoadPacketsAt(root, policy, query.Region, query.Scope, knownAt, true)
	if err != nil || stats.Mode != "indexed" {
		t.Fatalf("indexed load: %+v, %v", stats, err)
	}
	full, err := ingest.LoadPacketsAudited(root, policy, query.Region, query.Scope)
	if err != nil {
		t.Fatal(err)
	}
	want, err := AnalyzeBehavior(context.Background(), query, knownAt, "T-17", policy, full)
	if err != nil {
		t.Fatal(err)
	}
	got, err := AnalyzeBehavior(context.Background(), query, knownAt, "T-17", policy, indexed)
	if err != nil {
		t.Fatal(err)
	}
	a, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(got)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("complete behavior report differs from full replay: %v\nfull: %s\nindexed: %s", err, a, b)
	}
	return got, stats
}
