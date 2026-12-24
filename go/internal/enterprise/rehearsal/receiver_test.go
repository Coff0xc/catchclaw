package rehearsal

import (
	"maps"
	"slices"
	"testing"
	"time"
)

func TestNoNewSubmissionOnSenderExitOrMissingHistory(t *testing.T) {
	raw, err := Scenario("restart")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"restart", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			in := cloneInput(t, raw)
			in.Deliveries[1].Kind = kind
			if !in.Deliveries[1].At.After(in.Execution.ExpiresAt) {
				t.Fatal("expected a read-only lookup after expiration")
			}
			for _, fault := range []string{"interrupted", "lost"} {
				in.Deliveries[0].Fault = fault
				withHistory := simulate(t, in)
				h := withHistory.Handoff
				if withHistory.Decision != "passed" || h.Submissions != 1 || h.Duplicates != 1 || h.StatusQueries != 1 || h.Applications != 1 || !slices.Equal(h.AppliedTargets, h.Targets) {
					t.Fatalf("sender exit must query retained status: %s / %s", fault, withHistory.ReasonCode)
				}
			}
			in.Deliveries = in.Deliveries[1:]
			noHistory := simulate(t, in)
			h := noHistory.Handoff
			if noHistory.Decision != "pending" || noHistory.ReasonCode != "status_unknown" || h.StatusQueries != 1 || h.Submissions != 0 || h.Applications != 0 || h.ReceiptRef != "" || len(h.AppliedTargets) != 0 || noHistory.Drill.State != "not_started" {
				t.Fatalf("redelivery without history must stop: %s", noHistory.ReasonCode)
			}
		})
	}
	// An ambiguous response is terminal even when a second submit is present.
	in := cloneInput(t, raw)
	in.Deliveries[0].Fault = "unknown"
	in.Deliveries[0].StatusAt = in.Deliveries[0].At.Add(time.Second)
	in.Deliveries[1].Kind = "submit"
	stopped := simulate(t, in)
	if stopped.ReasonCode != "status_unknown" || stopped.Handoff.Submissions != 1 || stopped.Handoff.Applications != 1 || len(stopped.Handoff.AppliedTargets) != 0 || stopped.Handoff.ReceiptRef != "" {
		t.Fatal("operation was retried or confirmed after unknown status")
	}
	in.Deliveries[0].Fault = "interrupted"
	in.Deliveries[0].StatusAt = time.Time{}
	blocked := simulate(t, in)
	if blocked.Decision != "blocked" || blocked.ReasonCode != "unexpected_submission" || blocked.Handoff.Submissions != 1 {
		t.Fatal("blind retry accepted")
	}
	in.Deliveries[0].Fault = "rejected"
	rejected := simulate(t, in)
	if rejected.Decision != "failed" || rejected.ReasonCode != "receiver_rejected" || rejected.Handoff.Applications != 0 || len(rejected.Handoff.AppliedTargets) != 0 || rejected.Handoff.Submissions != 1 {
		t.Fatal("receiver refusal did not stop subsequent operations")
	}
}

func TestReceiverOwnsReceiptAndNeverReversesUnrelatedChanges(t *testing.T) {
	in := bundle(t, "partial")
	before := map[string]Binding{}
	for _, b := range in.Preflight.Bindings {
		before[b.DeploymentID] = b
	}
	r := receiver{revision: in.Request.PreviousRevision, bindings: maps.Clone(before), original: maps.Clone(before)}
	d, q, g := in.Deliveries[0], in.Request, in.Execution.GrantRef
	r.revision = "other"
	if _, accepted := r.accept(q, g, d); accepted || r.saved != nil || !maps.Equal(r.bindings, before) {
		t.Fatal("accepted stale version")
	}
	r.revision = q.PreviousRevision
	row, ok := r.accept(q, g, d)
	if !ok || len(row.Applied) != 1 || len(q.Targets) != 2 {
		t.Fatal("expected exactly one partial update")
	}
	receiptHash := ref(row)
	row.Applied[0].To = "tampered"
	if r.compensate(row) {
		t.Fatal("accepted modified receipt")
	}
	d.Kind = "duplicate"
	current := maps.Clone(r.bindings)
	prior, ok := r.accept(q, g, d)
	if !ok || ref(prior) != receiptHash || !maps.Equal(r.bindings, current) {
		t.Fatal("receipt alias or second application")
	}
	if _, ok := r.accept(q, "demo-other-grant", d); ok {
		t.Fatal("grant substitution allowed")
	}
	different := q
	different.Targets = slices.Clone(q.Targets)
	different.Targets[0].To = "other"
	if _, ok := r.accept(different, g, d); ok {
		t.Fatal("same key and changed body allowed")
	}
	d.RequestRef = ref(different)
	if _, ok := r.accept(different, g, d); ok {
		t.Fatal("same key and changed digest allowed")
	}
	// The untouched protected deployment drifted without a new version.
	delete(r.bindings, "aftersales-01")
	drift := maps.Clone(r.bindings)
	if r.compensate(prior) || !maps.Equal(r.bindings, drift) {
		t.Fatal("rolled back over an unrelated change")
	}
	r.bindings = current
	if !r.compensate(prior) || r.compensate(prior) || !maps.Equal(r.bindings, before) || r.revision == q.PreviousRevision {
		t.Fatal("compensation must be exact and single-use with a new revision")
	}
}

func TestCompensationRequiresExactAuthorityAndIndependentWholeSnapshot(t *testing.T) {
	raw, err := Scenario("compensate")
	if err != nil {
		t.Fatal(err)
	}
	success := evaluate(t, raw)
	h := success.Handoff
	if success.Decision != "compensated" || h.Compensations != 1 || len(h.AppliedTargets) != 1 || h.AppliedTargets[0] != h.Targets[0] || h.CompensationRef == "" || h.CompensationRevision != "r18-partial-compensated" || !h.CompensationVerified || success.CloseRecommended {
		t.Fatal("invalid rollback evidence")
	}
	for _, tc := range []struct {
		name, state, reason string
		count               int
		modify              func(*Compensation)
	}{
		{"absent grant", "pending", "compensate_grant_missing", 0, func(c *Compensation) { c.Grant = nil }},
		{"unbound grant", "blocked", "compensate_grant_mismatch", 0, func(c *Compensation) { c.Grant.ObjectRef = ref("other") }},
		{"self approval", "blocked", "compensate_not_independent", 0, func(c *Compensation) { c.Grant.ApproverRef = c.Grant.HolderRef }},
		{"expired", "blocked", "compensate_lease_invalid", 0, func(c *Compensation) { c.Grant.ExpiresAt = c.At }},
		{"missing readback", "pending", "compensation_readback_missing", 1, func(c *Compensation) { c.Readback = nil }},
		{"partial readback", "pending", "compensation_readback_missing", 1, func(c *Compensation) { c.Readback.Bindings = c.Readback.Bindings[1:] }},
		{"wrong readback", "failed", "compensation_readback_failed", 1, func(c *Compensation) { c.Readback.Bindings[0].Binding = "other" }},
		{"duplicate readback", "failed", "compensation_readback_failed", 1, func(c *Compensation) { c.Readback.Bindings[0] = c.Readback.Bindings[1] }},
		{"stale version", "blocked", "rollback_revision_drift", 1, func(c *Compensation) { c.Readback.Revision = "r17" }},
		{"self readback", "blocked", "rollback_evidence_mismatch", 1, func(c *Compensation) { c.Readback.AuthorityRef = c.Grant.HolderRef }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := cloneInput(t, raw)
			tc.modify(in.Compensation)
			r := simulate(t, in)
			if r.Decision != tc.state || r.ReasonCode != tc.reason || r.Handoff.Compensations != tc.count || r.Handoff.CompensationVerified || r.CloseRecommended || r.Drill.State != "not_started" {
				t.Fatalf("unsafe compensation: %s / %s", r.Decision, r.ReasonCode)
			}
		})
	}
}
