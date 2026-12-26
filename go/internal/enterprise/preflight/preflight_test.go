package preflight

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type row map[string]any
type fixture struct {
	p     ingest.Policy
	r     Request
	now   time.Time
	feeds map[string]row
}

func number(n int64) *int64 { return &n }

func example() *fixture {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	f := &fixture{
		p: ingest.Policy{Schema: ingest.PolicySchema, TenantID: "demo", Region: "eu", Purpose: ingest.RuntimePurpose, DataClass: "synthetic", OutputDir: "unused"},
		r: Request{TenantID: "demo", Region: "eu", Scope: ingest.Scope{Environment: "sim", Connector: "billing"}, RequestID: "request-10",
			ActorRef: "agent-a", DeploymentID: "deploy-a", TaskID: "task-a", AuthorizationID: "grant-a", Resource: "payment", Operation: "refund",
			ObjectRef: "order-9", RecipientRef: "card-4", Currency: "CNY", AmountMinor: number(6000), Fields: []string{"reason", "amount"},
			PolicyRevision: "policy-3", PermissionRevision: "permission-5"},
		now: now, feeds: map[string]row{},
	}
	start := now.Add(-5 * time.Minute)
	r := f.r
	f.register("directory", ingest.DirectorySchema, "configuration", "directory-1", row{
		"deployment_id": r.DeploymentID, "asset_ref": "agent-a", "observed_at": start, "owner_ref": "team-a",
	})
	action := row{"deployment_id": r.DeploymentID, "resource": r.Resource, "operation": r.Operation, "approval_required": true, "observed_at": start}
	f.register("effective", ingest.PermissionsSchema, "configuration", r.PermissionRevision, maps.Clone(action))
	action["task_id"] = r.TaskID
	f.register("policy", ingest.TasksSchema, "configuration", r.PolicyRevision, action)
	f.register("tasks", ingest.BehaviorTasksSchema, "scheduler", "tasks-1", row{
		"task_id": r.TaskID, "deployment_id": r.DeploymentID, "actor_ref": r.ActorRef, "observed_at": start,
	})
	f.register("grants", ingest.BehaviorGrantsSchema, "board", "grant-1", row{
		"authorization_id": r.AuthorizationID, "task_id": r.TaskID, "decision": "approved", "reviewer_ref": "reviewer-a",
		"resource": r.Resource, "object_ref": r.ObjectRef, "operation": r.Operation, "recipient_ref": r.RecipientRef,
		"fields": []string{"amount", "reason"}, "currency": "CNY", "limit_minor": 10000, "max_transactions": 2,
		"policy_revision": r.PolicyRevision, "permission_revision": r.PermissionRevision,
		"valid_from": start, "valid_until": now.Add(10 * time.Minute), "observed_at": start.Add(time.Second),
	})
	f.register("calls", ingest.BehaviorInvocationsSchema, "execution", "calls-1")
	f.register("ledger", ingest.BehaviorLedgerSchema, "settlement", "books-1")
	return f
}

// Build the same versioned exports as a producer, then use the registered
// runtime adapter. A source with no rows still has a full received window.
func (f *fixture) register(id, schema, issuer, revision string, records ...row) {
	f.p.Sources = append(f.p.Sources, ingest.Source{ID: id, Schema: schema, AuthorityRef: issuer, Scope: f.r.Scope})
	if records == nil {
		records = []row{}
	}
	for i, v := range records {
		v["event_id"] = fmt.Sprintf("%s-%d", id, i)
	}
	d := row{"schema": schema, "tenant_id": f.p.TenantID, "region": f.p.Region, "scope": f.r.Scope,
		"source_id": id, "source_revision": revision, "data_class": "synthetic", "mode": "full",
		"started_at": f.now.Add(-5 * time.Minute), "ended_at": f.now.Add(-2 * time.Second),
		"page": ingest.Page{Number: 1, Total: 1}, "records": records}
	if schema == ingest.BehaviorInvocationsSchema {
		d["sampling"] = "all"
	}
	f.feeds[id] = d
}

func (f *fixture) first(id string) row { return f.feeds[id]["records"].([]row)[0] }

func (f *fixture) deliver(t *testing.T, s *runtimeview.Snapshot, index int, at time.Time) {
	t.Helper()
	state := &s.Sources[index]
	state.LastSequence++
	state.LastReceivedAt = at
	d := f.feeds[state.SourceID]
	d["batch_id"] = fmt.Sprintf("%s-%d", state.SourceID, state.LastSequence)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	route, err := f.p.AuthorizeRuntime(state.SourceID, f.p.Region)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := ingest.NormalizeRuntime(route, raw, at)
	if err != nil {
		t.Fatalf("%s: %v", state.SourceID, err)
	}
	s.Batches = append(s.Batches, runtimeview.ReceivedBatch{Sequence: state.LastSequence, ReceivedAt: at, Batch: batch})
	s.Generation++
}

func (f *fixture) snapshot(t *testing.T) runtimeview.Snapshot {
	t.Helper()
	s := runtimeview.Snapshot{TenantID: f.p.TenantID, Region: f.p.Region, Complete: true, CapturedAt: f.now}
	for i, src := range f.p.Sources {
		s.Sources = append(s.Sources, runtimeview.SourceState{SourceID: src.ID, Scope: src.Scope, Active: true})
		f.deliver(t, &s, i, f.now.Add(-time.Second))
	}
	if err := s.Validate(f.p); err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *fixture) check(t *testing.T, decision, reason string) Decision {
	t.Helper()
	snapshot := f.snapshot(t)
	d := expect(t, Evaluate(snapshot, f.p, f.r, f.now, time.Minute), decision, reason)
	f.compareCheckpoint(t, snapshot, d)
	return d
}

func expect(t *testing.T, d Decision, state, reason string) Decision {
	t.Helper()
	if d.Schema != Schema || d.Decision != state || !slices.Equal(d.Reasons, []string{reason}) || !evidence.IsHash(d.DecisionID) ||
		!evidence.IsHash(d.RequestDigest) || (d.ValidUntil != nil) != (state == Allow) {
		t.Fatalf("wanted %s/%s, got %+v", state, reason, d)
	}
	return d
}

func TestBoundDecisionAndIndependentReceipts(t *testing.T) {
	f := example()
	s := f.snapshot(t)
	input, _ := json.Marshal(s)
	d := expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), Allow, "authorization_verified")
	if !d.UsageKnown || d.Generation != 7 || len(d.Evidence) != 7 || d.UsedMinor == nil || *d.UsedMinor != 0 || d.Transactions != 0 ||
		!d.ValidUntil.Equal(f.now.Add(58*time.Second)) || d.RequestID != f.r.RequestID || !d.EvaluatedAt.Equal(f.now) {
		t.Fatalf("incomplete receipt %+v", d)
	}
	got, _ := json.Marshal(s)
	if !bytes.Equal(input, got) || f.r.Fields[0] != "reason" {
		t.Fatal("evidence or proposed fields were changed")
	}
	raw, _ := json.Marshal(d)
	for _, secret := range []string{"agent-a", "reviewer-a", "order-9", "card-4", "team-a", "grant-a"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("decision included %s", secret)
		}
	}
	slices.Reverse(s.Batches)
	slices.Reverse(s.Sources)
	slices.Reverse(f.p.Sources)
	slices.Reverse(f.r.Fields)
	if retry := Evaluate(s, f.p, f.r, f.now, time.Minute); !reflect.DeepEqual(retry, d) {
		t.Fatal("order changed decision")
	}
	if retry := Evaluate(s, f.p, f.r, f.now.Add(time.Second), time.Minute); retry.DecisionID != d.DecisionID {
		t.Fatal("stable retry changed identity")
	}
	f.r.AmountMinor = number(5999)
	if other := Evaluate(s, f.p, f.r, f.now, time.Minute); other.DecisionID == d.DecisionID || other.RequestDigest == d.RequestDigest {
		t.Fatal("amount not bound")
	}
	f.r.AmountMinor = number(6000)
	f.r.RequestID = "other-request"
	if other := Evaluate(s, f.p, f.r, f.now, time.Minute); other.DecisionID == d.DecisionID {
		t.Fatal("request id not bound")
	}
	expect(t, Evaluate(s, f.p, f.r, *d.ValidUntil, time.Minute), Hold, "source_stale")
}

func TestRequestBoundaries(t *testing.T) {
	f := example()
	s := f.snapshot(t)
	for _, tc := range []struct {
		name          string
		change        func(*Request)
		state, reason string
	}{
		{"missing id", func(r *Request) { r.RequestID = "" }, Hold, "invalid_request"},
		{"tenant", func(r *Request) { r.TenantID = "other" }, Deny, "scope_mismatch"},
		{"region", func(r *Request) { r.Region = "us" }, Deny, "scope_mismatch"},
		{"environment", func(r *Request) { r.Scope.Environment = "elsewhere" }, Deny, "scope_mismatch"},
		{"connector", func(r *Request) { r.Scope.Connector = "other" }, Deny, "scope_mismatch"},
		{"actor", func(r *Request) { r.ActorRef = "colleague" }, Deny, "task_subject_mismatch"},
		{"deployment", func(r *Request) { r.DeploymentID = "deploy-b" }, Hold, "deployment_unconfirmed"},
		{"task", func(r *Request) { r.TaskID = "other" }, Deny, "permission_denied"},
		{"grant", func(r *Request) { r.AuthorizationID = "other" }, Hold, "authorization_missing"},
		{"resource", func(r *Request) { r.Resource = "other" }, Deny, "permission_denied"},
		{"action", func(r *Request) { r.Operation = "write" }, Deny, "permission_denied"},
		{"object", func(r *Request) { r.ObjectRef = "order-other" }, Deny, "outside_authorization"},
		{"recipient", func(r *Request) { r.RecipientRef = "card-other" }, Deny, "outside_authorization"},
		{"field", func(r *Request) { r.Fields = []string{"address"} }, Deny, "field_outside_authorization"},
		{"duplicates", func(r *Request) { r.Fields = []string{"amount", "amount"} }, Hold, "invalid_request"},
		{"wildcard", func(r *Request) { r.Resource = "*" }, Hold, "invalid_request"},
		{"policy", func(r *Request) { r.PolicyRevision = "stale" }, Deny, "policy_revision_mismatch"},
		{"permission", func(r *Request) { r.PermissionRevision = "stale" }, Deny, "permission_revision_mismatch"},
		{"currency", func(r *Request) { r.Currency = "EUR" }, Deny, "currency_mismatch"},
		{"unknown", func(r *Request) { r.AmountMinor = nil }, Hold, "invalid_request"},
		{"negative", func(r *Request) { r.AmountMinor = number(-1) }, Hold, "invalid_request"},
		{"over", func(r *Request) { r.AmountMinor = number(10001) }, Deny, "amount_limit_exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := f.r
			tc.change(&r)
			d := expect(t, Evaluate(s, f.p, r, f.now, time.Minute), tc.state, tc.reason)
			if tc.reason == "scope_mismatch" && (len(d.Evidence) != 0 || d.Generation != 0) {
				t.Fatal("scope disclosure")
			}
		})
	}
}

func TestReceiverCoverage(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fixture, *runtimeview.Snapshot)
		reason string
	}{
		{"incomplete", func(_ *fixture, s *runtimeview.Snapshot) { s.Complete = false }, "incomplete_snapshot"},
		{"missing", func(_ *fixture, s *runtimeview.Snapshot) { s.Batches = s.Batches[1:] }, "invalid_snapshot"},
		{"withdrawn", func(_ *fixture, s *runtimeview.Snapshot) { s.Sources[2].Active = false }, "source_inactive"},
		{"gap", func(_ *fixture, s *runtimeview.Snapshot) { s.Sources[6].Gap = true }, "source_gap"},
		{"clock", func(f *fixture, s *runtimeview.Snapshot) { s.CapturedAt = f.now.Add(time.Second) }, "invalid_clock"},
		{"early", func(f *fixture, s *runtimeview.Snapshot) { s.CapturedAt = f.now.Add(-3 * time.Second) }, "invalid_snapshot"},
		{"foreign receipt", func(_ *fixture, s *runtimeview.Snapshot) { s.Batches[0].Batch.Run.Scope.Connector = "other" }, "invalid_snapshot"},
		{"time", func(f *fixture, s *runtimeview.Snapshot) { s.Batches[0].Batch.Run.EndedAt = &f.now }, "source_clock_invalid"},
		{"time absent", func(_ *fixture, s *runtimeview.Snapshot) { s.Batches[1].Batch.Observations[0].ObservedAt = nil }, "observation_time_unknown"},
		{"missing issuer", func(f *fixture, _ *runtimeview.Snapshot) { f.p.Sources[4].AuthorityRef = "" }, "authority_missing"},
		{"same issuer", func(f *fixture, _ *runtimeview.Snapshot) { f.p.Sources[6].AuthorityRef = "Execution" }, "authority_conflict"},
		{"legacy policy", func(f *fixture, _ *runtimeview.Snapshot) { f.p.Purpose = "risk_assessment" }, "invalid_snapshot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := example()
			s := f.snapshot(t)
			tc.change(f, &s)
			d := expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), Hold, tc.reason)
			if len(d.Evidence) != 0 {
				t.Fatal("evidence before checking scope and authorizations")
			}
		})
	}
}

func TestGrantAndPermission(t *testing.T) {
	for _, tc := range []struct {
		name          string
		change        func(*fixture)
		state, reason string
	}{
		{"weak approval", func(f *fixture) { f.first("effective")["approval_required"] = false }, Deny, "permission_denied"},
		{"missing condition", func(f *fixture) { delete(f.first("policy"), "approval_required") }, Hold, "permission_unconfirmed"},
		{"permission removed", func(f *fixture) { f.feeds["effective"]["records"] = []row{} }, Hold, "permission_unconfirmed"},
		{"self", func(f *fixture) { f.first("grants")["reviewer_ref"] = f.r.ActorRef }, Deny, "self_approval"},
		{"stale grant", func(f *fixture) { f.first("grants")["policy_revision"] = "stale" }, Deny, "authorization_revision_mismatch"},
		{"expiry", func(f *fixture) { f.first("grants")["valid_until"] = f.now }, Deny, "authorization_expired_or_inactive"},
		{"future", func(f *fixture) { f.first("grants")["valid_from"] = f.now.Add(time.Minute) }, Deny, "authorization_expired_or_inactive"},
		{"grant window", func(f *fixture) { delete(f.first("grants"), "valid_until") }, Hold, "authorization_window_missing"},
		{"missing grant amount", func(f *fixture) { delete(f.first("grants"), "limit_minor") }, Hold, "limit_missing"},
		{"missing task", func(f *fixture) { f.feeds["tasks"]["records"] = []row{} }, Hold, "task_missing"},
		{"delegated", func(f *fixture) { f.first("tasks")["parent_task_id"] = "other" }, Hold, "delegation_unconfirmed"},
		{"sampled", func(f *fixture) { f.feeds["calls"]["sampling"] = "sampled" }, Hold, "source_sampled"},
		{"late ledger", func(f *fixture) { f.feeds["ledger"]["ended_at"] = f.now.Add(-3 * time.Second) }, Hold, "ledger_behind_calls"},
		{"partial history", func(f *fixture) { f.feeds["ledger"]["started_at"] = f.now.Add(-time.Minute) }, Hold, "budget_window_incomplete"},
		{"delta", func(f *fixture) { f.feeds["ledger"]["mode"] = "delta" }, Hold, "coverage_incomplete"},
		{"ambiguous source", func(f *fixture) { f.register("other", ingest.DirectorySchema, "issuer", "dir-2") }, Hold, "ambiguous_source"},
	} {
		t.Run(tc.name, func(t *testing.T) { f := example(); tc.change(f); f.check(t, tc.state, tc.reason) })
	}
}

func TestLateRevocation(t *testing.T) {
	f := example()
	s := f.snapshot(t)
	before := expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), Allow, "authorization_verified")
	f.feeds["grants"]["records"] = []row{{"event_id": "withdrawal", "task_id": f.r.TaskID, "authorization_id": f.r.AuthorizationID,
		"observed_at": f.now.Add(-time.Minute), "decision": "revoked"}}
	f.feeds["grants"]["mode"] = "delta"
	s.CapturedAt = f.now.Add(time.Second)
	f.deliver(t, &s, 4, s.CapturedAt)
	after := expect(t, Evaluate(s, f.p, f.r, s.CapturedAt, time.Minute), Deny, "authorization_revoked")
	if after.DecisionID == before.DecisionID || after.Generation != 8 || len(after.Evidence) != 8 {
		t.Fatal("late receipt not bound")
	}
	slices.Reverse(s.Batches)
	if retry := Evaluate(s, f.p, f.r, s.CapturedAt, time.Minute); !reflect.DeepEqual(after, retry) {
		t.Fatal("ordering changed late revocation")
	}
	expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), Hold, "invalid_clock")
}

func TestRequestApproval(t *testing.T) {
	f := example()
	f.register("approvals", ingest.ApprovalsSchema, "board", "decision-2", row{
		"correlation_id": f.r.RequestID, "approver_ref": "supervisor", "deployment_id": f.r.DeploymentID,
		"actor_ref": f.r.ActorRef, "task_id": f.r.TaskID, "resource": f.r.Resource, "object_ref": f.r.ObjectRef,
		"operation": f.r.Operation, "decision": "approved", "observed_at": f.now.Add(-5 * time.Second), "expires_at": f.now.Add(7 * time.Second),
	})
	d := f.check(t, Allow, "authorization_verified")
	if !d.ValidUntil.Equal(f.now.Add(7 * time.Second)) {
		t.Fatal("approval expiry not applied")
	}
	v := f.first("approvals")
	v["correlation_id"] = "other"
	f.check(t, Hold, "approval_missing")
	v["correlation_id"] = f.r.RequestID
	v["expires_at"] = f.now
	f.check(t, Deny, "approval_expired")
	delete(v, "expires_at")
	v["decision"] = "denied"
	f.check(t, Deny, "request_denied")
}

func TestExactLargeAmountBinding(t *testing.T) {
	f := example()
	const unit int64 = 1 << 53
	f.first("grants")["limit_minor"] = unit
	s := f.snapshot(t)
	f.r.AmountMinor = number(unit)
	exact := expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), Allow, "authorization_verified")
	f.r.AmountMinor = number(unit + 1)
	over := expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), Deny, "amount_limit_exceeded")
	if exact.RequestDigest == over.RequestDigest || exact.DecisionID == over.DecisionID || !reflect.DeepEqual(exact.Evidence, over.Evidence) {
		t.Fatal("adjacent large amounts were not bound to the same evidence independently")
	}
	slices.Sort(f.r.Fields)
	raw, err := json.Marshal(f.r)
	if err != nil || !bytes.Contains(raw, []byte("9007199254740993")) || over.RequestDigest != evidence.HashBytes(raw) {
		t.Fatal("request digest differs from typed JSON with sorted fields")
	}
}

func TestRevisionsAndConflictingCoverage(t *testing.T) {
	for _, tc := range []struct {
		name          string
		change        func(*fixture)
		state, reason string
	}{
		{"reused identity", func(f *fixture) { f.first("effective")["approval_required"] = false }, Hold, "observation_conflict"},
		{"ambiguous", func(f *fixture) { f.feeds["effective"]["source_revision"] = "newer" }, Hold, "ambiguous_snapshot"},
		{"new effective", func(f *fixture) {
			f.feeds["effective"]["source_revision"] = "newer"
			f.feeds["effective"]["ended_at"] = f.now
		}, Deny, "permission_revision_mismatch"},
		{"missing current", func(f *fixture) { f.feeds["effective"]["records"] = []row{}; f.feeds["effective"]["ended_at"] = f.now }, Hold, "permission_unconfirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := example()
			s := f.snapshot(t)
			tc.change(f)
			f.deliver(t, &s, 1, f.now)
			d := expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), tc.state, tc.reason)
			slices.Reverse(s.Batches)
			if !reflect.DeepEqual(d, Evaluate(s, f.p, f.r, f.now, time.Minute)) {
				t.Fatal("receipt order changed current permissions")
			}
		})
	}
}

func TestLateFullWithdrawalAndTaskConflict(t *testing.T) {
	f := example()
	s := f.snapshot(t)
	f.feeds["grants"]["records"] = []row{{"event_id": "revoked", "task_id": f.r.TaskID, "authorization_id": f.r.AuthorizationID,
		"observed_at": f.now.Add(-time.Minute), "decision": "revoked"}}
	f.deliver(t, &s, 4, f.now)
	expect(t, Evaluate(s, f.p, f.r, f.now, time.Minute), Deny, "authorization_revoked")
	f = example()
	task := f.first("tasks")
	other := maps.Clone(task)
	other["actor_ref"], other["event_id"] = "different", "task-other"
	f.feeds["tasks"]["records"] = []row{task, other}
	f.check(t, Hold, "task_conflict")
	f = example()
	grant := f.first("grants")
	second := maps.Clone(grant)
	second["limit_minor"], second["event_id"] = 8000, "second-approval"
	f.feeds["grants"]["records"] = []row{grant, second}
	f.check(t, Hold, "grant_conflict")
}

func TestCurrentAuthorityAndAmountlessCount(t *testing.T) {
	f := example()
	f.first("directory")["valid_to"] = f.now.Add(30 * time.Second)
	f.first("grants")["valid_until"] = f.now.Add(12 * time.Second)
	d := f.check(t, Allow, "authorization_verified")
	if !d.ValidUntil.Equal(f.now.Add(12 * time.Second)) {
		t.Fatal("grant did not shorten the decision window")
	}
	f.first("grants")["valid_until"] = f.now.Add(time.Minute)
	d = f.check(t, Allow, "authorization_verified")
	if !d.ValidUntil.Equal(f.now.Add(30 * time.Second)) {
		t.Fatal("deployment expiry missing")
	}
	f.r.Operation = "update"
	f.r.Currency = ""
	f.r.AmountMinor = nil
	for _, id := range []string{"grants", "effective", "policy"} {
		f.first(id)["operation"] = "update"
	}
	delete(f.first("grants"), "currency")
	delete(f.first("grants"), "limit_minor")
	d = f.check(t, Allow, "authorization_verified")
	if !d.UsageKnown || d.UsedMinor != nil {
		t.Fatal("non-monetary allowance acquired a currency amount")
	}
	delete(f.first("grants"), "max_transactions")
	f.check(t, Hold, "limit_missing")
}
