package workbench

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
)

func ownerStats(f *deliveryFixture, role string) *ownerSummary {
	f.t.Helper()
	raw := f.call(role, http.MethodGet, "/api/checks", "", 200)
	var v checkView
	if json.Unmarshal(raw, &v) != nil || v.OwnerDelivery == nil {
		f.t.Fatal("missing receipt counts")
	}
	for _, private := range []string{"result_digest", "subject_ref", "approval_ref", f.grant.Dispatch.SubjectRef, f.s.access.ownerRealm} {
		if strings.Contains(string(raw), private) {
			f.t.Fatal("private assignment reference in checks")
		}
	}
	return v.OwnerDelivery
}

func TestOwnerSameWindowRenewalDoesNotDelayUnresolvedWork(t *testing.T) {
	for _, signed := range []bool{false, true} {
		f := ownerWorkflow(t)
		initial := ownerTask(f)
		start := initial.IssuedAt
		err := f.s.advance(&dispatch.Command{Action: "enable", IntervalSeconds: 300}, start, leasedActor(t, f.s, f.key["operator"]), "1")
		if err != nil {
			t.Fatal(err)
		}
		c := ownerOpen(f, "operator")
		if signed {
			f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 200)
		}
		f.open()
		for _, seconds := range []int{300, 301, 600} {
			stamp := start.Add(time.Duration(seconds) * time.Second)
			f.s.pulse(stamp)
			v := ownerTask(f)
			escalated := !signed || seconds == 600
			if v.ID == initial.ID || v.Overdue != escalated || (v.Assignee == "on-call") != escalated {
				t.Fatalf("signed %v at %ds, assignee %s overdue %v", signed, seconds, v.Assignee, v.Overdue)
			}
			due := initial.DueAt
			if signed {
				due = due.Add(5 * time.Minute)
			}
			if !v.DueAt.Equal(due) {
				t.Fatal("poll changed an unresolved handoff deadline")
			}
			f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 409)
			if ownerStats(f, "operator").Confirmed != 0 {
				t.Fatal("old receipt inherited by new check")
			}
		}
		events := 0
		for _, e := range f.s.checkState.Events {
			if e.Subject == ownerDemoSubject && e.Kind == "reassigned" {
				events++
			}
		}
		if events != 1 {
			t.Fatal("timeout redirect was missed or repeated")
		}
	}
}

func TestOwnerRevokeReassignAndRecurrence(t *testing.T) {
	f := ownerWorkflow(t)
	prior := ownerOpen(f, "operator")
	f.call("operator", "POST", f.route+"/receipt", receiptBody(prior), 200)
	second := ownerOpen(f, "operator")
	if second.Revision == prior.Revision {
		t.Fatal("reassignment reused previous binding")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(prior), 409)
	f.call("operator", "POST", f.route+"/receipt", receiptBody(second), 200)
	f.open()
	ownerCommand(f, "admin", `{"action":"revoke","reason":"source-retired"}`, 200)
	if f.brief("operator") != nil {
		t.Fatal("revoked source retained an active summary")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(second), 409)
	f.open()
	ownerCommand(f, "admin", `{"action":"resume","reason":"fresh-approval"}`, 200)
	if ownerStats(f, "admin").Confirmed != 0 {
		t.Fatal("grant renewal inherited receipt")
	}
	third := ownerOpen(f, "operator")
	if third.Revision == second.Revision {
		t.Fatal("renewal reused summary revision")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(third), 200)
	ownerCommand(f, "operator", `{"action":"repair"}`, 200)
	if !f.s.current.byID[f.id].Lifecycle.CloseRecommended || ownerStats(f, "operator").Confirmed != 0 {
		t.Fatal("repair merged with receipt")
	}
	ownerCommand(f, "operator", `{"action":"follow"}`, 200)
	if f.s.current.byID[f.id].Lifecycle.Round != 2 || ownerStats(f, "operator").Confirmed != 0 {
		t.Fatal("recurrence lost the original case or reused receipt")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(third), 409)
	next := ownerOpen(f, "operator")
	f.call("operator", "POST", f.route+"/receipt", receiptBody(next), 200)
	f.open()
	if ownerStats(f, "operator").Confirmed != 1 || f.s.current.byID[f.id].Lifecycle.CloseRecommended {
		t.Fatal("recurrence receipt became closure")
	}
}

func TestOwnerDeclineAbsenceAndRace(t *testing.T) {
	for _, why := range []string{"declined", "absent", "race"} {
		f := ownerWorkflow(t)
		task := ownerTask(f)
		redirect := func(code string) string {
			return fmt.Sprintf(`{"action":"reassign","task_id":"%s","reason":"%s","request_id":"owner-switch"}`, task.ID, code)
		}
		c := ownerOpen(f, "operator")
		if !ownerStats(f, "operator").Rows[task.ID].CanDecline || ownerStats(f, "viewer").Rows[task.ID].CanDecline {
			t.Fatal("wrong decline audience")
		}
		ownerCommand(f, "operator", redirect("absent"), 409)
		ownerCommand(f, "admin", redirect("declined"), 409)
		ownerCommand(f, "operator", redirect("manual-handoff"), 409)
		if why == "race" {
			var sign, decline int
			var wg sync.WaitGroup
			wg.Go(func() {
				sign = protectedRequest(f.h, f.key["operator"], "POST", f.route+"/receipt", receiptBody(c)).Code
			})
			wg.Go(func() { decline = postedCheck(f.h, f.key["operator"], "/api/checks", redirect("declined")).Code })
			wg.Wait()
			oneWinner := sign == 200 && decline == 409 || decline == 200 && sign == 409
			if !oneWinner {
				t.Fatalf("race %d / %d", sign, decline)
			}
			f.open()
			if (ownerStats(f, "admin").Confirmed == 1) != (sign == 200) {
				t.Fatal("winner was lost on restart")
			}
			continue
		}
		role := "operator"
		if why == "absent" {
			role = "admin"
		}
		ownerCommand(f, role, redirect(why), 200)
		ownerCommand(f, role, redirect(why), 200)
		f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 409)
		next := ownerOpen(f, "admin")
		f.call("admin", "POST", f.route+"/receipt", receiptBody(next), 200)
		f.s.pulse(task.DueAt)
		v := ownerTask(f)
		if v.Overdue || v.Status != "escalated" || v.Assignee != "on-call" {
			t.Fatal("on-time backup was escalated again")
		}
		n := 0
		for _, e := range f.s.checkState.Events {
			if e.Kind == "reassigned" && e.TaskID == task.ID && e.Reason == why {
				n++
			}
		}
		if n != 1 {
			t.Fatal("redirect reason lost")
		}
	}
}

func TestOwnerLiveAuthorityAndPublicationBarrier(t *testing.T) {
	f := ownerWorkflow(t)
	c := ownerOpen(f, "operator")
	original := leasePolicy(t, f.policy)
	p := leasedActor(t, f.s, f.key["operator"])
	record := logChange(p, "acknowledge", f.id, ownerReceiptTarget)
	record.Confirmation, record.OwnerSubject = c, p.lease.subject
	initial := f.s.current.sequence
	edit := leasePolicy(t, f.policy)
	edit.Users[1].SubjectRef = newOwnerRef()
	writeLeasePolicy(t, f.policy, edit)
	next := f.s.current
	err := f.s.db.Update(func(tx *bolt.Tx) error { return f.s.writeChange(tx, &next, record) })
	if !errors.Is(err, errAccessChanged) {
		t.Fatalf("stale commit %v", err)
	}
	f.open()
	if f.s.current.sequence != initial {
		t.Fatal("denied write changed journal")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 409)
	for _, change := range []func(*accessPolicy){
		func(p *accessPolicy) { p.Responsibilities = nil },
		func(p *accessPolicy) {
			p.Responsibilities[0].Until = time.Now().UTC().Add(-time.Millisecond)
			p.Responsibilities[0].From = p.Responsibilities[0].Until.Add(-time.Hour)
		},
		func(p *accessPolicy) { p.Responsibilities[0].From = time.Now().UTC().Add(time.Hour) },
		func(p *accessPolicy) { p.Responsibilities[0].Approval = "new-review" },
	} {
		writeLeasePolicy(t, f.policy, original)
		edit = leasePolicy(t, f.policy)
		change(&edit)
		writeLeasePolicy(t, f.policy, edit)
		f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 409)
		if ownerStats(f, "admin").Confirmed != 0 {
			t.Fatal("invalid authority credited")
		}
	}
	writeLeasePolicy(t, f.policy, original)
	f.open()
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 409)
	c = ownerOpen(f, "operator")
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 200)
	original.Users[1].Revoked = true
	writeLeasePolicy(t, f.policy, original)
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 401)
	f.open()
	if ownerStats(f, "admin").Confirmed != 0 {
		t.Fatal("revoked account suppressed timer")
	}
	f.s.pulse(ownerTask(f).DueAt)
	if ownerTask(f).Status != "escalated" {
		t.Fatal("revocation bypassed escalation")
	}
}

func TestOwnerEvidenceIdentityIsExact(t *testing.T) {
	f := ownerWorkflow(t)
	c := ownerOpen(f, "operator")
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 200)
	for _, change := range []func(*dispatch.Snapshot, *dispatch.Task){
		func(v *dispatch.Snapshot, _ *dispatch.Task) { v.Scope.TenantID = "another" },
		func(v *dispatch.Snapshot, _ *dispatch.Task) { v.Round++ },
		func(v *dispatch.Snapshot, _ *dispatch.Task) { v.Authorized = false },
		func(_ *dispatch.Snapshot, d *dispatch.Task) { d.Grant++ },
		func(_ *dispatch.Snapshot, d *dispatch.Task) { d.CaseID = newOwnerRef() },
		func(_ *dispatch.Snapshot, d *dispatch.Task) { d.ID = newOwnerRef() },
		func(_ *dispatch.Snapshot, d *dispatch.Task) { d.BindingID = "replaced" },
		func(_ *dispatch.Snapshot, d *dispatch.Task) { d.RouteRef = "replacement.example" },
		func(_ *dispatch.Snapshot, d *dispatch.Task) { d.Revision = "new-revision" },
		func(_ *dispatch.Snapshot, d *dispatch.Task) { d.ResultDigest = newOwnerRef() },
		func(_ *dispatch.Snapshot, d *dispatch.Task) { d.At = d.At.Add(time.Second) },
		func(_ *dispatch.Snapshot, d *dispatch.Task) { d.KnownAt = d.KnownAt.Add(time.Second) },
		func(_ *dispatch.Snapshot, d *dispatch.Task) { d.Status = "needs_evidence" },
	} {
		v, tgt := f.s.checkState, ownerTask(f)
		change(&v, &tgt)
		a := f.s.access.deliveryAuthority()
		a.owner.bind(v, tgt)
		timer := a.ownerTimer(f.s.current, v)
		if timer.Covers(ownerTask(f)) {
			t.Fatal("different task credited")
		}
	}
}

func TestOwnerClockDenominatorsAndBackupDelay(t *testing.T) {
	f := ownerWorkflow(t)
	before := ownerStats(f, "operator")
	if before.Total != 2 || before.Due != 0 || before.Pending != 2 || before.Confirmed != 0 || before.Unmapped != 1 || before.Escalated != 0 {
		t.Fatal("owner denominator dropped unmapped deployment")
	}
	example, ok := dispatch.ExampleReceipt(f.s.checkState)
	if !ok {
		t.Fatal("no source receipt")
	}
	raw, err := json.Marshal(example)
	if err != nil {
		t.Fatal(err)
	}
	ownerCommand(f, "operator", string(raw), 200)
	if ownerStats(f, "operator").Confirmed != 0 {
		t.Fatal("source delivery became owner receipt")
	}
	c := ownerOpen(f, "operator")
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 200)
	happy := ownerStats(f, "operator")
	if happy.Confirmed != 1 || happy.Late != 0 || happy.FromFirstLocalObservation == nil || happy.FromFirstLocalObservation.Samples != 1 {
		t.Fatal("on-time receipt missing")
	}
	_, row := f.state("received")
	if row.ObservedElapsed != nil || row.Elapsed == nil {
		t.Fatal("mixed frozen and local clocks")
	}
	late := ownerWorkflowAt(t, time.Now().UTC().Add(-6*time.Minute))
	late.s.pulse(time.Now().UTC())
	c = ownerOpen(late, "admin")
	late.call("admin", "POST", late.route+"/receipt", receiptBody(c), 200)
	late.open()
	m := ownerStats(late, "admin")
	if m.Total != 2 || m.Due != 2 || m.Confirmed != 1 || m.Pending != 1 || m.DuePending != 1 || m.Unmapped != 1 || m.Escalated != 2 || m.Late != 1 || m.UnknownTime != 0 {
		t.Fatalf("late row totals %+v", m)
	}
	timing := m.FromFirstLocalObservation
	if timing == nil || timing.Samples != 1 || timing.Median < 360000 || timing.P90 < 360000 {
		t.Fatal("local first observation not retained")
	}
}

func TestOwnerWithdrawalSurvivesPolicyRestoration(t *testing.T) {
	f := ownerWorkflow(t)
	c := ownerOpen(f, "operator")
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 200)
	original := leasePolicy(t, f.policy)
	changed := leasePolicy(t, f.policy)
	epoch, sequence := f.s.access.ownerEpoch(), f.s.current.sequence
	// A change to authentication material does not change the registered person.
	changed.Users[1].Digest = newOwnerRef()
	writeLeasePolicy(t, f.policy, changed)
	f.call("operator", "GET", f.route, "", 401)
	if ownerStats(f, "admin").Confirmed != 1 || f.s.access.ownerEpoch() != epoch {
		t.Fatal("credential rotation changed recipient identity")
	}
	changed.Responsibilities = nil
	writeLeasePolicy(t, f.policy, changed)
	if ownerStats(f, "admin").Confirmed != 0 || f.s.access.ownerEpoch() == epoch || f.s.current.sequence != sequence {
		t.Fatal("withdrawal was not isolated to the authority header")
	}
	writeLeasePolicy(t, f.policy, original)
	f.open()
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 409)
	if ownerStats(f, "operator").Confirmed != 0 || f.s.current.sequence != sequence {
		t.Fatal("old policy silently reinstated a withdrawn assignment")
	}
}
