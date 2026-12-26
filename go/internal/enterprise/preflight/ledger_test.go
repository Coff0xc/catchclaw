package preflight

import (
	"maps"
	"math"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func (f *fixture) spent(amount int64) {
	r := f.r
	intent := row{"event_id": "intent", "operation_id": "op-1", "kind": "operation", "observed_at": f.now.Add(-3 * time.Minute),
		"authorization_id": r.AuthorizationID, "task_id": r.TaskID, "actor_ref": r.ActorRef, "deployment_id": r.DeploymentID,
		"resource": r.Resource, "object_ref": r.ObjectRef, "operation": r.Operation, "recipient_ref": r.RecipientRef,
		"policy_revision": r.PolicyRevision, "permission_revision": r.PermissionRevision}
	attempt := maps.Clone(intent)
	attempt["event_id"], attempt["kind"], attempt["attempt_id"], attempt["tool_status"] = "attempt", "attempt", "try-1", "succeeded"
	attempt["observed_at"] = f.now.Add(-2 * time.Minute)
	f.feeds["calls"]["records"] = []row{intent, attempt}
	f.feeds["ledger"]["records"] = []row{{
		"event_id": "book", "observed_at": f.now.Add(-time.Minute), "task_id": r.TaskID, "operation_id": "op-1", "attempt_id": "try-1",
		"transaction_id": "tx-1", "status": "settled", "recipient_ref": r.RecipientRef, "object_ref": r.ObjectRef,
		"currency": "CNY", "amount_minor": amount, "fields": []string{"amount", "reason"},
	}}
}

func TestAmountAndTransactionLimits(t *testing.T) {
	f := example()
	f.spent(4000)
	first := f.check(t, Allow, "authorization_verified")
	if !first.UsageKnown || first.UsedMinor == nil || *first.UsedMinor != 4000 || first.Transactions != 1 {
		t.Fatal("prior settlement missed")
	}
	f.r.AmountMinor = number(6001)
	f.check(t, Deny, "amount_limit_exceeded")
	f.r.AmountMinor = number(6000)
	f.first("grants")["max_transactions"] = 1
	f.check(t, Deny, "transaction_limit_exceeded")
	f.first("grants")["max_transactions"] = 2
	f.r.RequestID = "op-1"
	f.check(t, Hold, "request_already_observed")
	f.r.RequestID = "request-10"
	s := f.snapshot(t)
	f.deliver(t, &s, 6, f.now)
	d := expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), Allow, "authorization_verified")
	if d.UsedMinor == nil || *d.UsedMinor != 4000 || d.Transactions != 1 || d.DecisionID == first.DecisionID {
		t.Fatal("same transaction redelivery charged twice or new evidence omitted")
	}
	// A later full report cannot remove spending by simply dropping a row.
	f.feeds["ledger"]["records"] = []row{}
	f.feeds["ledger"]["ended_at"] = f.now
	f.deliver(t, &s, 6, f.now)
	expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), Hold, "spending_unconfirmed")
}

func TestIncompleteOrContradictorySpending(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fixture)
		reason string
	}{
		{"only tool", func(f *fixture) { f.feeds["ledger"]["records"] = []row{} }, "spending_unconfirmed"},
		{"only ledger", func(f *fixture) { f.feeds["calls"]["records"] = []row{} }, "spending_unconfirmed"},
		{"missing attempt", func(f *fixture) { f.feeds["calls"]["records"] = []row{f.first("calls")} }, "invocation_unconfirmed"},
		{"different actor", func(f *fixture) { f.first("calls")["actor_ref"] = "other" }, "invocation_unconfirmed"},
		{"conflicting call", func(f *fixture) {
			extra := maps.Clone(f.first("calls"))
			extra["event_id"] = "second"
			extra["actor_ref"] = "other"
			f.feeds["calls"]["records"] = append(f.feeds["calls"]["records"].([]row), extra)
		}, "invocation_conflict"},
		{"absent transaction", func(f *fixture) { delete(f.first("ledger"), "transaction_id") }, "unattributed_effect"},
		{"no amount", func(f *fixture) { delete(f.first("ledger"), "amount_minor") }, "spending_unconfirmed"},
		{"no receipt", func(f *fixture) { delete(f.first("ledger"), "attempt_id") }, "unattributed_effect"},
		{"currency", func(f *fixture) { f.first("ledger")["currency"] = "EUR" }, "spending_unconfirmed"},
		{"recipient", func(f *fixture) { f.first("ledger")["recipient_ref"] = "other" }, "spending_unconfirmed"},
		{"object", func(f *fixture) { f.first("ledger")["object_ref"] = "other" }, "spending_unconfirmed"},
		{"wrong task", func(f *fixture) { f.first("ledger")["task_id"] = "other" }, "spending_unconfirmed"},
		{"pending", func(f *fixture) { f.first("ledger")["status"] = "pending" }, "spending_unconfirmed"},
		{"reversal", func(f *fixture) { f.first("ledger")["status"] = "reversed"; f.first("ledger")["reversal_of"] = "tx-9" }, "spending_unconfirmed"},
		{"before attempt", func(f *fixture) { f.first("ledger")["observed_at"] = f.now.Add(-3 * time.Minute) }, "spending_unconfirmed"},
		{"conflicting terminal", func(f *fixture) {
			v := f.first("ledger")
			extra := maps.Clone(v)
			extra["event_id"] = "book-2"
			extra["amount_minor"] = 1
			f.feeds["ledger"]["records"] = []row{v, extra}
		}, "transaction_conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := example()
			f.spent(4000)
			tc.change(f)
			d := f.check(t, Hold, tc.reason)
			if d.UsageKnown || d.UsedMinor != nil || d.ValidUntil != nil {
				t.Fatal("unproved amount or allow window")
			}
		})
	}
}

func TestDistinctSettlementsAndOverflow(t *testing.T) {
	f := example()
	f.spent(3000)
	one := f.first("ledger")
	two := maps.Clone(one)
	two["event_id"], two["transaction_id"] = "book-2", "tx-2"
	f.feeds["ledger"]["records"] = []row{two, one}
	f.first("grants")["max_transactions"] = 4
	d := f.check(t, Deny, "amount_limit_exceeded")
	if !d.UsageKnown || d.Transactions != 2 || *d.UsedMinor != 6000 {
		t.Fatal("distinct transactions merged")
	}
	f.first("grants")["limit_minor"] = int64(math.MaxInt64)
	one["amount_minor"] = int64(math.MaxInt64)
	two["amount_minor"] = 1
	f.check(t, Hold, "spending_unconfirmed")
	f.feeds["ledger"]["records"] = []row{one}
	f.check(t, Deny, "amount_limit_exceeded")
}

func TestNoCrossConnectorSubstitution(t *testing.T) {
	f := example()
	other := ingest.Scope{Environment: f.r.Scope.Environment, Connector: "separate"}
	f.register("foreign", ingest.BehaviorGrantsSchema, "other-issuer", "foreign-grant")
	f.p.Sources[7].Scope = other
	f.feeds["foreign"]["scope"] = other
	s := f.snapshot(t)
	d := expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), Allow, "authorization_verified")
	if len(d.Evidence) != 7 || slices.ContainsFunc(d.Evidence, func(v Evidence) bool { return v.SourceID == "foreign" }) {
		t.Fatal("foreign evidence leaked")
	}
	f.r.Scope = other
	otherDecision := expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), Hold, "source_missing")
	if len(otherDecision.Evidence) != 0 {
		t.Fatal("foreign authorization borrowed sources")
	}
}

func TestConcurrentEvaluationIsReadOnly(t *testing.T) {
	f := example()
	f.spent(3000)
	s := f.snapshot(t)
	want := Evaluate(s, f.p, f.r, f.now, time.Minute)
	done := make(chan Decision, 20)
	for range cap(done) {
		go func() { done <- Evaluate(s, f.p, f.r, f.now, time.Minute) }()
	}
	for range cap(done) {
		if !reflect.DeepEqual(<-done, want) {
			t.Fatal("reader affected another evaluation")
		}
	}
}
