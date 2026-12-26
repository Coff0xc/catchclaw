package preflight

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type testIndex map[[2]string][]byte

func (i testIndex) Get(kind, id string, dest any) error {
	if data := i[[2]string{kind, id}]; data != nil {
		return json.Unmarshal(data, dest)
	}
	return nil
}
func (i testIndex) Put(kind, id string, value any) error {
	b, err := json.Marshal(value)
	if err == nil {
		i[[2]string{kind, id}] = b
	}
	return err
}

// Exercise the replay fixtures through the same domain reducer. Visit the
// ledger before the calls, but preserve each source's receiver sequence.
func (f *fixture) compareCheckpoint(t *testing.T, full runtimeview.Snapshot, want Decision) {
	t.Helper()
	var state Checkpoint
	index := testIndex{}
	heads := full
	heads.Batches, heads.Complete = nil, false
	type key struct {
		id  string
		seq uint64
	}
	rows := map[key]runtimeview.ReceivedBatch{}
	var gen uint64
	for _, src := range slices.Backward(heads.Sources) {
		for _, b := range full.Batches {
			if b.Batch.Run.SourceID != src.SourceID {
				continue
			}
			gen++
			rows[key{src.SourceID, b.Sequence}] = b
			if err := state.Apply(index, b, gen, 1, evidence.HashBytes([]byte(b.Batch.Run.RunID))); err != nil {
				t.Fatal(err)
			}
		}
	}
	read := func(id string, seq uint64) (runtimeview.ReceivedBatch, error) {
		b, ok := rows[key{id, seq}]
		if !ok {
			return b, fmt.Errorf("unknown receipt")
		}
		return b, nil
	}
	got, err := state.Evaluate(index, heads, f.p, f.r, time.Minute, time.Time{}, read)
	if err != nil {
		t.Fatal(err)
	}
	if !evidence.IsHash(got.DecisionID) || len(got.Evidence) > len(want.Evidence) {
		t.Fatal("invalid evidence projection")
	}
	for _, w := range got.Evidence {
		if !slices.Contains(want.Evidence, w) {
			t.Fatal("unrecognized receipt")
		}
	}
	// Prefix evidence and identity have a separate representation. Everything
	// else must match, including nil amounts, timestamps and reason precedence.
	got.Evidence, got.Coverage, got.DecisionID = nil, nil, ""
	want.Evidence, want.DecisionID = nil, ""
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("derived %+v, replay %+v", got, want)
	}
}

func (f *fixture) compare(t *testing.T, s runtimeview.Snapshot, state, reason string) {
	t.Helper()
	want := expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), state, reason)
	f.compareCheckpoint(t, s, want)
}

func TestCheckpointHistoryWinsOverCurrentOmission(t *testing.T) {
	cases := []struct {
		id, reason string
		mutate     func(row)
	}{
		{"tasks", "task_conflict", func(v row) { v["actor_ref"] = "another" }},
		{"grants", "grant_conflict", func(v row) { v["limit_minor"] = 10001 }},
		{"calls", "invocation_conflict", func(v row) { v["recipient_ref"] = "another" }},
		{"ledger", "transaction_conflict", func(v row) { v["amount_minor"] = 4100 }},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			f := example()
			f.spent(4000)
			full := f.snapshot(t)
			n := slices.IndexFunc(full.Sources, func(s runtimeview.SourceState) bool { return s.SourceID == tc.id })
			feed := f.feeds[tc.id]
			original := feed["records"]
			changed := maps.Clone(f.first(tc.id))
			tc.mutate(changed)
			changed["event_id"] = "different"
			feed["records"], feed["ended_at"] = []row{changed}, f.now.Add(-10*time.Second)
			f.deliver(t, &full, n, f.now)
			feed["records"], feed["ended_at"] = original, f.now.Add(-2*time.Second)
			f.deliver(t, &full, n, f.now)
			f.compare(t, full, Hold, tc.reason)
		})
	}
}

func TestCheckpointCurrentAndOtherGrant(t *testing.T) {
	f := example()
	f.spent(4000)
	full := f.snapshot(t)
	calls, ledger := f.feeds["calls"], f.feeds["ledger"]
	originalCalls, originalLedger := calls["records"], ledger["records"]
	// A complete export cannot release money by omitting rows.
	ledger["records"], ledger["ended_at"] = []row{}, f.now.Add(-time.Second)
	f.deliver(t, &full, 6, f.now)
	f.compare(t, full, Hold, "spending_unconfirmed")
	calls["records"], calls["ended_at"] = []row{}, f.now.Add(-time.Second)
	f.deliver(t, &full, 5, f.now)
	f.compare(t, full, Hold, "invocation_unconfirmed")
	f.r.RequestID = "try-1"
	f.compare(t, full, Hold, "request_already_observed")
	f.r.RequestID = "new"
	calls["records"], calls["ended_at"] = originalCalls, f.now
	ledger["records"], ledger["ended_at"] = originalLedger, f.now
	f.deliver(t, &full, 5, f.now)
	f.deliver(t, &full, 6, f.now)
	f.compare(t, full, Allow, "authorization_verified")
	// A different grant need not be in the current window, but an unmatched
	// old effect still blocks until its exact attempt and intent arrive.
	effect := maps.Clone(f.first("ledger"))
	effect["event_id"], effect["transaction_id"], effect["operation_id"], effect["attempt_id"] = "book2", "tx2", "op2", "a2"
	ledger["records"], ledger["ended_at"] = []row{effect}, f.now.Add(-10*time.Second)
	f.deliver(t, &full, 6, f.now)
	f.compare(t, full, Hold, "spending_unconfirmed")
	old := calls["records"].([]row)
	op, attempt := maps.Clone(old[0]), maps.Clone(old[1])
	for _, v := range []row{op, attempt} {
		v["authorization_id"], v["operation_id"] = "other", "op2"
	}
	op["event_id"] = "other-op"
	attempt["attempt_id"], attempt["event_id"] = "a2", "other-attempt"
	calls["records"], calls["ended_at"] = []row{attempt}, f.now.Add(-10*time.Second)
	f.deliver(t, &full, 5, f.now)
	f.compare(t, full, Hold, "invocation_unconfirmed")
	calls["records"] = []row{op}
	f.deliver(t, &full, 5, f.now)
	f.compare(t, full, Allow, "authorization_verified")
}

func TestCheckpointSameCutoffAndApproval(t *testing.T) {
	f := example()
	f.register("approvals", ingest.ApprovalsSchema, "board", "decision-2", row{
		"correlation_id": f.r.RequestID, "approver_ref": "supervisor", "deployment_id": f.r.DeploymentID,
		"actor_ref": f.r.ActorRef, "task_id": f.r.TaskID, "resource": f.r.Resource, "object_ref": f.r.ObjectRef,
		"operation": f.r.Operation, "decision": "approved", "observed_at": f.now.Add(-5 * time.Second), "expires_at": f.now.Add(7 * time.Second),
	})
	full := f.snapshot(t)
	feed := f.feeds["grants"]
	original := feed["records"]
	feed["mode"], feed["records"] = "delta", []row{}
	f.deliver(t, &full, 4, f.now)
	feed["mode"], feed["records"], feed["source_revision"] = "full", original, "grant-2"
	f.deliver(t, &full, 4, f.now)
	f.compare(t, full, Allow, "authorization_verified")
	approval := f.feeds["approvals"]
	old := approval["records"]
	deny := maps.Clone(f.first("approvals"))
	deny["event_id"], deny["decision"] = "late-denial", "denied"
	delete(deny, "expires_at")
	approval["records"], approval["mode"] = []row{deny}, "delta"
	f.deliver(t, &full, 7, f.now)
	approval["records"], approval["mode"], approval["ended_at"] = old, "full", f.now
	f.deliver(t, &full, 7, f.now)
	f.compare(t, full, Deny, "request_denied")
}
