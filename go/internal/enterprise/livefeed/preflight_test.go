package livefeed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

type item map[string]any
type billingFlow struct {
	s             *Store
	cfg           Config
	req           preflight.Request
	now, consumer time.Time
	path          string
	feeds         map[string]item
}

func billingBlueprint(t *testing.T) *billingFlow {
	t.Helper()
	amount := int64(6000)
	r := preflight.Request{TenantID: "test", Region: "eu", Scope: ingest.Scope{Environment: "lab", Connector: "refunds"},
		RequestID: "proposed", AuthorizationID: "approval", ActorRef: "worker", DeploymentID: "agent", TaskID: "task", PolicyRevision: "policy", PermissionRevision: "effective",
		Operation: "refund", Resource: "payment", ObjectRef: "order", RecipientRef: "card", AmountMinor: &amount, Currency: "CNY", Fields: []string{"amount"}}
	f := &billingFlow{req: r, now: fixed, consumer: fixed.Add(40 * time.Second), path: filepath.Join(t.TempDir(), "feed.db"), feeds: map[string]item{}}
	f.cfg.Policy = ingest.Policy{Schema: ingest.PolicySchema, TenantID: r.TenantID, Region: r.Region, Purpose: ingest.RuntimePurpose, DataClass: "synthetic"}
	start := fixed.Add(-5 * time.Minute)
	register := func(id, schema string, records ...item) {
		for i, rec := range records {
			rec["event_id"] = fmt.Sprintf("%s-%d", id, i)
			if rec["observed_at"] == nil {
				rec["observed_at"] = start
			}
		}
		f.cfg.Policy.Sources = append(f.cfg.Policy.Sources, ingest.Source{ID: id, Scope: r.Scope, Schema: schema, AuthorityRef: "source-" + id})
		f.cfg.Grants = append(f.cfg.Grants, Grant{SourceID: id, Generation: 1, NotBefore: fixed.Add(-time.Hour), ExpiresAt: fixed.Add(time.Hour), TokenSHA256: digest(token(id))})
		f.feeds[id] = item{"schema": schema, "tenant_id": r.TenantID, "region": r.Region, "scope": r.Scope, "source_id": id, "source_revision": id,
			"data_class": "synthetic", "mode": "full", "started_at": start, "ended_at": fixed.Add(-2 * time.Second),
			"page": ingest.Page{Number: 1, Total: 1}, "records": records}
	}
	register("directory", ingest.DirectorySchema, item{"deployment_id": r.DeploymentID, "owner_ref": "team", "asset_ref": "asset"})
	perm := item{"deployment_id": r.DeploymentID, "resource": r.Resource, "operation": r.Operation, "approval_required": true}
	register("effective", ingest.PermissionsSchema, maps.Clone(perm))
	perm["task_id"] = r.TaskID
	register("policy", ingest.TasksSchema, perm)
	register("tasks", ingest.BehaviorTasksSchema, item{"task_id": r.TaskID, "deployment_id": r.DeploymentID, "actor_ref": r.ActorRef})
	register("grants", ingest.BehaviorGrantsSchema, item{"task_id": r.TaskID, "authorization_id": r.AuthorizationID, "decision": "approved", "reviewer_ref": "reviewer",
		"resource": r.Resource, "object_ref": r.ObjectRef, "operation": r.Operation, "recipient_ref": r.RecipientRef, "fields": r.Fields, "currency": r.Currency,
		"limit_minor": 10000, "max_transactions": 2, "policy_revision": r.PolicyRevision, "permission_revision": r.PermissionRevision,
		"valid_from": start, "valid_until": fixed.Add(10 * time.Minute), "observed_at": start.Add(time.Second)})
	op := item{"kind": "operation", "operation_id": "refund", "task_id": r.TaskID, "authorization_id": r.AuthorizationID,
		"deployment_id": r.DeploymentID, "actor_ref": r.ActorRef, "resource": r.Resource, "object_ref": r.ObjectRef, "operation": r.Operation, "recipient_ref": r.RecipientRef,
		"policy_revision": r.PolicyRevision, "permission_revision": r.PermissionRevision, "observed_at": fixed.Add(-3 * time.Minute)}
	attempt := maps.Clone(op)
	attempt["kind"], attempt["attempt_id"], attempt["tool_status"], attempt["observed_at"] = "attempt", "try", "succeeded", fixed.Add(-2*time.Minute)
	register("calls", ingest.BehaviorInvocationsSchema, op, attempt)
	f.feeds["calls"]["sampling"] = "all"
	register("ledger", ingest.BehaviorLedgerSchema, item{"operation_id": "refund", "attempt_id": "try", "transaction_id": "transfer",
		"status": "settled", "object_ref": r.ObjectRef, "recipient_ref": r.RecipientRef, "currency": r.Currency, "fields": r.Fields, "amount_minor": 4000, "observed_at": fixed.Add(-time.Minute)})
	return f
}

func billing(t *testing.T) *billingFlow {
	t.Helper()
	f := billingBlueprint(t)
	f.restart(t)
	for _, src := range f.cfg.Policy.Sources {
		f.send(t, src.ID, 1, 201, "accepted")
	}
	return f
}

func (f *billingFlow) restart(t *testing.T) {
	t.Helper()
	if f.s != nil {
		if err := f.s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	f.s = openTest(t, f.path, f.cfg, func() time.Time { return f.now })
}

func (f *billingFlow) wire(id string, n int) []byte {
	data := maps.Clone(f.feeds[id])
	data["batch_id"] = fmt.Sprintf("%s-%d", id, n)
	b, err := json.Marshal(data)
	if err != nil {
		panic(err)
	}
	return b
}

func (f *billingFlow) send(t *testing.T, id string, n, status int, code string) Receipt {
	t.Helper()
	return invoke(t, f.s, request(id, n, string(f.wire(id, n))), status, code)
}

// Build a cold, pre-index event file. Grouping writes keeps the fixture small
// and fast. Only setup uses grouped commits. Each observation goes through
// normalization and the same receipt, event uniqueness and manifest writes.
func (f *billingFlow) appendN(t *testing.T, id string, n int, prepare func(int)) {
	t.Helper()
	route, err := f.cfg.Policy.AuthorizeRuntime(id, f.req.Region)
	if err != nil {
		t.Fatal(err)
	}
	for n > 0 {
		k := min(128, n)
		err = f.s.db.Update(func(tx *bolt.Tx) error {
			m, err := load(tx, f.s.reg, f.now)
			if err != nil {
				return err
			}
			p := m.Sources[id]
			for range k {
				if prepare != nil {
					prepare(int(p.Sequence) + 1)
				}
				batch, err := ingest.NormalizeRuntime(route, f.wire(id, int(p.Sequence)+1), f.now)
				if err != nil {
					return err
				}
				if err := commitBatch(t.Context(), tx, m, p, batch, f.now); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		n -= k
	}
}

// Only this test oracle materializes every original receipt. It must satisfy
// runtimeview.Validate without altering the receiver's raw snapshot limits.
func (f *billingFlow) replay(t *testing.T) preflight.Decision {
	t.Helper()
	var result preflight.Decision
	err := f.s.db.View(func(tx *bolt.Tx) error {
		m, err := load(tx, f.s.reg, f.now)
		if err != nil {
			return err
		}
		policy := f.s.reg.policy
		view := m.metadata(policy, f.now)
		until := f.consumer
		for _, state := range view.Sources {
			if !state.Active {
				continue
			}
			if expiry := m.Sources[state.SourceID].ExpiresAt; expiry.Before(until) {
				until = expiry
			}
			for seq := uint64(1); seq <= state.LastSequence; seq++ {
				r, err := readRecord(tx, state.SourceID, seq)
				if err != nil {
					return err
				}
				rb, err := r.received(tx)
				if err != nil {
					return err
				}
				view.Batches = append(view.Batches, rb)
			}
		}
		view.Complete = true
		if err := view.Validate(policy); err != nil {
			return err
		}
		result = preflight.EvaluateBounded(view, policy, f.req, f.now, time.Minute, until)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func (f *billingFlow) check(t *testing.T, state, reason string) (preflight.Decision, PreflightStats) {
	t.Helper()
	d, heads, stats, err := f.s.EvaluatePreflight(t.Context(), f.req, time.Minute, f.consumer)
	if err != nil || d.Decision != state || !slices.Equal(d.Reasons, []string{reason}) || !evidence.IsHash(d.DecisionID) {
		t.Fatalf("wanted %s/%s, got %s/%v: %+v %v", state, reason, d.Decision, d.Reasons, stats, err)
	}
	actual, err := f.s.SourceStates(t.Context(), []ingest.Scope{f.req.Scope})
	if err != nil || !reflect.DeepEqual(heads, actual) || heads.Complete || len(heads.Batches) != 0 {
		t.Fatalf("metadata changed: %v", err)
	}
	return d, stats
}

func compareReplay(t *testing.T, got, want preflight.Decision) {
	t.Helper()
	if len(want.Evidence) > 0 {
		if len(got.Coverage) != 7 {
			t.Fatalf("missing checkpoint evidence: %d", len(got.Coverage))
		}
		for _, cov := range got.Coverage {
			var seen uint64
			for _, v := range want.Evidence {
				if v.SourceID == cov.SourceID {
					seen++
				}
			}
			if seen == 0 || cov.ThroughSequence != seen || !evidence.IsHash(cov.PrefixDigest) ||
				!slices.ContainsFunc(got.Evidence, func(e preflight.Evidence) bool {
					return e.SourceID == cov.SourceID && e.Sequence == cov.CurrentSequence
				}) {
				t.Fatalf("bad coverage %+v", cov)
			}
		}
		for _, v := range got.Evidence {
			if !slices.Contains(want.Evidence, v) {
				t.Fatalf("invented evidence: %v", v)
			}
		}
	}
	// The two forms intentionally bind different evidence representations.
	got.DecisionID, got.Coverage, got.Evidence = "", nil, nil
	want.DecisionID, want.Evidence = "", nil
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("semantic difference\ngot  %+v\nwant %+v", got, want)
	}
}

func TestPreflightRecoverablePrefix(t *testing.T) {
	f := billing(t)
	setup := time.Now()
	f.appendN(t, "ledger", maxCatchupBatches+19, nil)
	setupTime := time.Since(setup)
	raw := view(t, f.s, 0)
	if raw.Complete || len(raw.Batches) != MaxSnapshotBatches ||
		preflight.Evaluate(raw, f.cfg.Policy, f.req, f.now, time.Minute).Reasons[0] != "incomplete_snapshot" {
		t.Fatal("raw snapshot limit relaxed")
	}
	before := time.Now()
	d, first := f.check(t, preflight.Hold, "checkpoint_pending")
	cold := time.Since(before)
	if first.Applied != maxCatchupBatches || first.Pending != 26 || first.Reused != 0 || first.Segments != 16 || d.ValidUntil != nil || len(d.Evidence) != 0 {
		t.Fatalf("catch-up %+v", first)
	}
	f.restart(t)
	before = time.Now()
	ok, resumed := f.check(t, preflight.Allow, "authorization_verified")
	resumeTime := time.Since(before)
	if resumed.Applied != 26 || resumed.Reused != maxCatchupBatches || resumed.Pending != 0 || ok.UsedMinor == nil || *ok.UsedMinor != 4000 ||
		ok.Transactions != 1 || !ok.ValidUntil.Equal(f.consumer) {
		t.Fatalf("resumed %+v", resumed)
	}
	before = time.Now()
	want := f.replay(t)
	replayTime := time.Since(before)
	compareReplay(t, ok, want)
	old := f.send(t, "ledger", 1, 200, "replayed")
	if !old.ReceivedAt.Equal(fixed) {
		t.Fatal("old receipt replaced")
	}
	f.restart(t)
	before = time.Now()
	same, warm := f.check(t, preflight.Allow, "authorization_verified")
	for range 99 {
		d, work := f.check(t, preflight.Allow, "authorization_verified")
		if work != warm || d.DecisionID != same.DecisionID {
			t.Fatal("warm review changed")
		}
	}
	warmTime := time.Since(before)
	if !reflect.DeepEqual(view(t, f.s, 0), raw) {
		t.Fatal("review changed raw evidence")
	}
	if !reflect.DeepEqual(same, ok) || warm.Applied != 0 || warm.Segments != 0 || warm.Reused != maxCatchupBatches+26 || warm.ReadBatches != 7 {
		t.Fatalf("re-read %+v", warm)
	}
	f.send(t, "ledger", maxCatchupBatches+21, 201, "accepted")
	before = time.Now()
	next, tail := f.check(t, preflight.Allow, "authorization_verified")
	tailTime := time.Since(before)
	if next.DecisionID == same.DecisionID || tail.Applied != 1 || tail.ReadBatches != 8 || tail.Segments != 1 || tail.Pending != 0 {
		t.Fatalf("tail %+v", tail)
	}
	compareReplay(t, next, f.replay(t))
	t.Logf("local setup=%s catchup=%s %+v resume=%s %+v warm100=%s %+v tail=%s %+v oracle=%s",
		setupTime, cold, first, resumeTime, resumed, warmTime, warm, tailTime, tail, replayTime)
}

func TestPreflightGapRevocationAndGrantExpiry(t *testing.T) {
	f := billing(t)
	initial, stats := f.check(t, preflight.Allow, "authorization_verified")
	if stats.Applied != 7 || stats.Reused != 0 {
		t.Fatalf("unexpected first read %+v", stats)
	}
	compareReplay(t, initial, f.replay(t))
	*f.req.AmountMinor++
	excess, _ := f.check(t, preflight.Deny, "amount_limit_exceeded")
	compareReplay(t, excess, f.replay(t))
	*f.req.AmountMinor--
	f.send(t, "grants", 3, 409, "sequence_gap")
	f.restart(t)
	gap, stats := f.check(t, preflight.Hold, "source_gap")
	if stats.ReadBatches != 0 || len(gap.Coverage) != 0 {
		t.Fatal("read through a gap")
	}
	compareReplay(t, gap, f.replay(t))
	f.send(t, "grants", 2, 201, "accepted")
	f.check(t, preflight.Hold, "source_gap")
	f.send(t, "grants", 3, 201, "accepted")
	next, stats := f.check(t, preflight.Allow, "authorization_verified")
	if stats.Applied != 2 || stats.Reused != 7 {
		t.Fatalf("recovered gap %+v", stats)
	}
	compareReplay(t, next, f.replay(t))
	original := maps.Clone(f.feeds["grants"])
	grant := f.feeds["grants"]
	grant["mode"], grant["ended_at"] = "delta", f.now.Add(-time.Minute)
	grant["records"] = []item{{"event_id": "revoke", "authorization_id": f.req.AuthorizationID, "task_id": f.req.TaskID, "decision": "revoked", "observed_at": f.now.Add(-2 * time.Minute)}}
	f.send(t, "grants", 4, 201, "accepted")
	late, stats := f.check(t, preflight.Deny, "authorization_revoked")
	if stats.Applied != 1 || !slices.ContainsFunc(late.Coverage, func(c preflight.Coverage) bool {
		return c.SourceID == "grants" && c.CurrentSequence == 3 && c.ThroughSequence == 4
	}) {
		t.Fatalf("late receipt replaced current business window: %+v", late.Coverage)
	}
	compareReplay(t, late, f.replay(t))
	f.feeds["grants"] = original
	f.send(t, "grants", 5, 201, "accepted")
	f.restart(t)
	denied, _ := f.check(t, preflight.Deny, "authorization_revoked")
	compareReplay(t, denied, f.replay(t))
	if !slices.ContainsFunc(denied.Evidence, func(e preflight.Evidence) bool { return e.SourceID == "grants" && e.Sequence == 4 }) {
		t.Fatal("lost revocation receipt")
	}
	f.cfg.Grants[0].Generation++
	f.cfg.Grants[0].Revoked = true
	if err := f.s.Reload(f.cfg); err != nil {
		t.Fatal(err)
	}
	inactive, stats := f.check(t, preflight.Hold, "source_inactive")
	if len(inactive.Evidence) != 0 || len(inactive.Coverage) != 0 || stats.ReadBatches != 0 {
		t.Fatal("inactive source retained visibility")
	}
	f.cfg.Grants[0].Generation++
	f.cfg.Grants[0].Revoked = false
	f.cfg.Grants[0].TokenSHA256 = digest(token("rotated"))
	f.cfg.Grants[0].ExpiresAt = f.now.Add(time.Second)
	if err := f.s.Reload(f.cfg); err != nil {
		t.Fatal(err)
	}
	f.check(t, preflight.Deny, "authorization_revoked")
	f.now = f.cfg.Grants[0].ExpiresAt
	f.check(t, preflight.Hold, "source_inactive")
}

func TestPreflightOlderWriterAndDamagedOriginal(t *testing.T) {
	f := billing(t)
	first, _ := f.check(t, preflight.Allow, "authorization_verified")
	// Simulate a transaction by an older writer unaware of the derived bucket.
	if err := f.s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(meta).Put([]byte("old-marker"), []byte("ok")) }); err != nil {
		t.Fatal(err)
	}
	f.restart(t)
	same, stats := f.check(t, preflight.Allow, "authorization_verified")
	if stats.Applied != 7 || stats.Reused != 0 || !reflect.DeepEqual(first, same) {
		t.Fatalf("stale index used: %+v", stats)
	}
	f.send(t, "ledger", 2, 201, "accepted")
	f.check(t, preflight.Allow, "authorization_verified")
	if err := f.s.db.Update(func(tx *bolt.Tx) error {
		r, err := readRecord(tx, "ledger", 1)
		if err != nil {
			return err
		}
		return tx.Bucket(batches).Delete(generationKey(r.Generation))
	}); err != nil {
		t.Fatal(err)
	}
	d, _, _, err := f.s.EvaluatePreflight(t.Context(), f.req, time.Minute, f.consumer)
	if !errors.Is(err, errCorrupt) || d.Decision != "" {
		t.Fatalf("missing earlier receipt allowed: %v %v", d.Decision, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, err := f.s.EvaluatePreflight(ctx, f.req, time.Minute, f.consumer); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
}

func TestPreflightConcurrentDistinctTransfers(t *testing.T) {
	f := billing(t)
	// Other grants use the same stream. Their old relationships are checked
	// even though only the latest window can establish this grant's usage.
	for _, id := range []string{"calls", "ledger"} {
		feed := f.feeds[id]
		rows := feed["records"].([]item)
		f.appendN(t, id, 512, func(n int) {
			batch := slices.Clone(rows)
			for i, row := range rows {
				v := maps.Clone(row)
				v["event_id"] = fmt.Sprintf("%s-%d-%d", id, n, i)
				v["operation_id"] = fmt.Sprintf("other-op-%d", n)
				if v["attempt_id"] != nil {
					v["attempt_id"] = fmt.Sprintf("other-try-%d", n)
				}
				if id == "calls" {
					v["authorization_id"] = fmt.Sprintf("other-grant-%d", n)
				} else {
					v["transaction_id"] = fmt.Sprintf("other-payment-%d", n)
				}
				batch = append(batch, v)
			}
			feed["records"], feed["ended_at"] = batch, f.now.Add(-2*time.Second+time.Duration(n)*time.Millisecond)
		})
	}
	want := f.replay(t)
	if want.Decision != preflight.Allow {
		t.Fatalf("reference %v", want.Reasons)
	}
	type result struct {
		d     preflight.Decision
		stats PreflightStats
		err   error
	}
	const readers = 20
	done := make(chan result, readers)
	for range readers {
		go func() {
			d, _, stats, err := f.s.EvaluatePreflight(t.Context(), f.req, time.Minute, f.consumer)
			done <- result{d, stats, err}
		}()
	}
	var applied uint64
	var decisionID string
	for range readers {
		res := <-done
		if res.err != nil || res.stats.Pending != 0 || res.stats.ReadBatches != res.stats.Applied+7 {
			t.Fatalf("review %v %+v", res.err, res.stats)
		}
		if decisionID != "" && decisionID != res.d.DecisionID {
			t.Fatal("reader dependent identity")
		}
		decisionID = res.d.DecisionID
		compareReplay(t, res.d, want)
		applied += res.stats.Applied
	}
	if applied != 1031 {
		t.Fatalf("re-applied work %d", applied)
	}
	f.req.RequestID = "other-op-2"
	seen, _ := f.check(t, preflight.Hold, "request_already_observed")
	compareReplay(t, seen, f.replay(t))
}

func TestPreflightCheckpointIsolation(t *testing.T) {
	f := billingBlueprint(t)
	a, b := f.req.Scope, f.req.Scope
	b.Connector = "other"
	for i, src := range f.cfg.Policy.Sources {
		next := src.ID + "-b"
		body := maps.Clone(f.feeds[src.ID])
		body["source_id"], body["scope"] = next, b
		f.feeds[next] = body
		src.ID, src.Scope = next, b
		grant := f.cfg.Grants[i]
		grant.SourceID, grant.TokenSHA256 = next, digest(token(next))
		f.cfg.Policy.Sources = append(f.cfg.Policy.Sources, src)
		f.cfg.Grants = append(f.cfg.Grants, grant)
	}
	f.restart(t)
	for _, src := range f.cfg.Policy.Sources {
		f.send(t, src.ID, 1, 201, "accepted")
	}
	f.feeds["grants-b"]["records"] = []item{{"event_id": "withdrawal", "authorization_id": f.req.AuthorizationID, "task_id": f.req.TaskID,
		"decision": "revoked", "observed_at": f.now.Add(-time.Minute)}}
	f.feeds["grants-b"]["mode"] = "delta"
	f.send(t, "grants-b", 2, 201, "accepted")
	f.req.Scope = b
	deny, other := f.check(t, preflight.Deny, "authorization_revoked")
	f.req.Scope = a
	allow, own := f.check(t, preflight.Allow, "authorization_verified")
	if own.Applied != 7 || other.Applied != 8 || len(allow.Coverage) != 7 || len(deny.Coverage) != 7 {
		t.Fatal("unrelated scope affected progress")
	}
	f.restart(t)
	f.req.Scope = b
	_, reuse := f.check(t, preflight.Deny, "authorization_revoked")
	if reuse.Applied != 0 || reuse.Reused != 8 {
		t.Fatal("scope checkpoint not reused")
	}
	f.req.TenantID = "unrelated"
	if _, _, _, err := f.s.EvaluatePreflight(t.Context(), f.req, time.Minute, f.consumer); !errors.Is(err, errScope) {
		t.Fatal("wrong tenant bound")
	}
}

func TestPreflightAtomicSegmentAndExpiry(t *testing.T) {
	f := billing(t)
	grant := &f.cfg.Grants[0]
	grant.Generation++
	grant.ExpiresAt = fixed.Add(10 * time.Second)
	grant.TokenSHA256 = digest(token("new-producer"))
	if err := f.s.Reload(f.cfg); err != nil {
		t.Fatal(err)
	}
	calls := 0
	f.s.clock = func() time.Time {
		calls++
		if calls == 1 {
			return fixed
		}
		return grant.ExpiresAt
	}
	if _, _, stats, err := f.s.EvaluatePreflight(t.Context(), f.req, time.Minute, f.consumer); !errors.Is(err, reason("snapshot_changed")) || stats.Applied != 0 {
		t.Fatalf("expired writer committed: %+v %v", stats, err)
	}
	f.restart(t)
	d, stats := f.check(t, preflight.Allow, "authorization_verified")
	if stats.Applied != 7 || !d.ValidUntil.Equal(grant.ExpiresAt) {
		t.Fatal("partial checkpoint retained or producer expiry lost")
	}
	if _, _, stats, err := f.s.EvaluatePreflight(t.Context(), f.req, time.Minute, fixed); !errors.Is(err, errExpired) || stats.ReadBatches != 0 {
		t.Fatal("expired consumer read evidence")
	}
}
