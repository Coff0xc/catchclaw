package workbench

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exceptions"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

func transferFollow(f *deliveryFixture, owner string, after time.Duration) {
	f.t.Helper()
	c := f.s.read().byID[f.id]
	in := ownerInput(f.t, c, "", owner)
	in.FollowAt = in.FollowAt.Add(after)
	f.call("admin", "POST", f.route+"/verify/upload", string(auditBytes(f.t, in)), 200)
}

func TestCurrentOwnerTransferRetiresDelivery(t *testing.T) {
	for _, subject := range []string{"mcp-live", "support-mcp"} {
		t.Run(subject, func(t *testing.T) {
			f := newDeliveryFixture(t)
			f.id = subjectID(t, f.s, subject)
			f.route = "/api/cases/" + f.id
			c := f.s.read().byID[f.id]
			f.grant.Owner, f.grant.CaseID = c.Owner, f.id
			f.mandates(f.grant)
			f.open()
			f.assign(0, "local-operator")
			if subject == "mcp-live" {
				f.call("operator", "POST", f.route+"/handoff", `{"action":"acknowledge","version":1,"reference":"accept-old"}`, 200)
			}
			old := f.brief("operator")
			if old == nil {
				t.Fatal("missing initial binding")
			}
			f.call("operator", "POST", f.route+"/receipt", receiptBody(old), 200)
			_, received := f.state("received")
			prior := f.s.read()
			item := prior.assignments[f.id]
			transferFollow(f, "team-current", time.Minute)
			pending := func() {
				t.Helper()
				view := roundView(f, c.Lifecycle.Round, "")
				if view.Owner != "team-current" || !view.Handoffs[0].OwnerChanged || view.Handoffs[0].OwnerRef != c.Owner ||
					view.Handoffs[0].Version != item.Version || view.Delivery == nil || view.Delivery.State != "assignment" || view.Delivery.Accepted ||
					!view.Delivery.Received.IsZero() || view.Delivery.Previous != received.Received {
					t.Fatalf("old owner or receipt still active: %s %+v %+v", view.Owner, view.Handoffs, view.Delivery)
				}
				if _, ok := prior.currentHandoff(c); !ok {
					t.Fatal("mutated original snapshot")
				}
				f.call("operator", "GET", f.route+"/brief", "", 403)
				f.call("admin", "GET", f.route+"/exception/example/accepted", "", 409)
				f.call("operator", "POST", f.route+"/receipt", receiptBody(old), 409)
				ack := assignmentCommand{Action: "acknowledge", Reference: "stale-ack", Version: item.Version, ExpectedOwner: &view.Owner}
				f.call("operator", "POST", f.route+"/handoff", string(auditBytes(t, ack)), 409)
				w := f.s.read()
				page := w.triage(triageFilter{Domain: "cases", Search: "team-current"})
				if page.Matched != 1 || page.Rows[0].CaseID != f.id || page.Rows[0].Assignee != "" || page.Rows[0].Owner != "team-current" {
					t.Fatal("stale triage", page.Rows)
				}
				if ex, err := w.exceptionSubject(f.id, len(w.Artifacts)); err != nil || ex.Acknowledged || ex.AssigneeRef != "" || ex.OwnerRef != "team-current" {
					t.Fatal("old exception eligible", ex, err)
				}
			}
			pending()
			f.open()
			pending()
			input, err := ticketFixture("paired")
			if err != nil {
				t.Fatal(err)
			}
			body := string(ticketJSON(t, input))
			f.call("operator", "POST", ticketAPI+"current", body, 403)
			var r ticket.Report
			if json.Unmarshal(f.call("admin", "POST", ticketAPI+"current", body, 200), &r) != nil {
				t.Fatal("ticket response")
			}
			rows := 0
			for _, row := range r.Deployments {
				if row.CaseID == f.id {
					rows++
					if row.State != "pending" || row.Reason != "binding_changed" || row.CaseDigest != "" || len(row.Calls) > 0 {
						t.Fatalf("stale ticket %+v", row)
					}
				}
			}
			if rows != 1 {
				t.Fatal("missing target")
			}
			current := "team-current"
			assign := assignmentCommand{Action: "assign", Assignee: "local-operator", Due: time.Now().UTC().Add(time.Hour), Version: item.Version, Reference: "new-handoff"}
			send := func(status int) {
				t.Helper()
				f.call("admin", "POST", f.route+"/handoff", string(auditBytes(t, assign)), status)
			}
			send(409)
			assign.ExpectedOwner = &c.Owner
			send(409)
			assign.ExpectedOwner = &current
			send(200)
			send(409)
			f.state("authority")
			if f.brief("operator") != nil {
				t.Fatal("previous mandate admitted")
			}
			f.grant.Owner = current
			f.mandates(f.grant)
			f.open()
			f.state("stale")
			next := f.brief("operator")
			if next == nil || next.Revision == old.Revision {
				t.Fatal("new authorization not bound")
			}
			f.call("operator", "POST", f.route+"/receipt", receiptBody(old), 409)
			f.call("operator", "POST", f.route+"/receipt", receiptBody(next), 200)
			f.open()
			f.state("received")
			if v := roundView(f, c.Lifecycle.Round, "local-operator"); v.Handoffs[0].OwnerRef != current || v.Handoffs[0].OwnerChanged || v.Handoffs[1].OwnerRef != c.Owner {
				t.Fatal("lost ownership history")
			}
		})
	}
}

func TestCurrentOwnerRejectsReactivationNotLateHistory(t *testing.T) {
	f := newDeliveryFixture(t)
	f.assign(0, "local-operator")
	owner := f.s.read().byID[f.id].Owner
	transferFollow(f, owner, 3*time.Minute)
	transferFollow(f, "earlier-team", time.Minute)
	transferFollow(f, "earlier-team", time.Minute)
	f.open()
	roundView(f, 2, "local-operator")
	transferFollow(f, "other-team", 4*time.Minute)
	transferFollow(f, owner, 5*time.Minute)
	for range 2 {
		v := roundView(f, 2, "")
		if !v.Handoffs[0].OwnerChanged || v.Owner != owner || v.Handoffs[0].Version != 1 {
			t.Fatal("transfer back reactivated old assignment")
		}
		f.open()
	}
}

func TestCurrentOwnerRestoresEarlierJournal(t *testing.T) {
	for _, move := range []bool{false, true} {
		f := &deliveryFixture{t: t, dir: t.TempDir()}
		f.open()
		t.Cleanup(func() { _ = f.s.close() })
		f.call("operator", "POST", "/api/sample", "", 200)
		f.id = subjectID(t, f.s, "mcp-live")
		f.route = "/api/cases/" + f.id
		if move {
			transferFollow(f, "team-changed", time.Minute)
		}
		// Reproduce the old wire format without an owner pin. The operator
		// would have seen the baseline owner on a verification report.
		w := f.s.read()
		now := time.Now().UTC()
		a := assignment{Version: 1, Assignee: "original", Actor: "local", Due: now.Add(time.Hour), Updated: now, Status: "assigned", Reference: "legacy", Round: 2}
		w.setAssignment(f.id, a)
		record := logChange(principal{Name: "local", Role: "admin"}, "assign", f.id, a.Assignee)
		record.Assignment = &a
		if err := f.s.commit(w, record); err != nil {
			t.Fatal(err)
		}
		f.open()
		got := f.s.read()
		item, active := got.currentHandoff(got.byID[f.id])
		if active == move || item.OwnerChanged != move || got.history[f.id][0].OwnerChanged {
			t.Fatal("old assignment migrated to another team", item)
		}
	}
}

func TestCurrentOwnerLegacyExceptionHistory(t *testing.T) {
	f := &deliveryFixture{t: t, dir: t.TempDir()}
	f.open()
	t.Cleanup(func() { _ = f.s.close() })
	f.call("operator", "POST", "/api/sample", "", 200)
	f.id = subjectID(t, f.s, "mcp-live")
	f.route = "/api/cases/" + f.id
	previous := f.s.read().byID[f.id].Owner
	transferFollow(f, "team-current", time.Minute)
	w := f.s.read()
	subject, err := w.exceptionSubject(f.id, len(w.Artifacts))
	if err != nil || subject.OwnerRef != "team-current" {
		t.Fatal("wrong current owner", subject, err)
	}
	subject.OwnerRef, subject.AssigneeRef = previous, previous
	raw, err := exceptions.Scenario("accepted", subject, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	record := logChange(principal{Name: "local", Role: "admin"}, "exception", f.id, "")
	ledger, err := exceptions.Update(w.exceptions[f.id], subject, raw, record.At)
	if err != nil {
		t.Fatal(err)
	}
	last, ok := ledger.Last()
	if !ok {
		t.Fatal("missing legacy exception")
	}
	w.setException(f.id, ledger)
	record.Target = last.Input.Request.Kind
	record.Exception = &exceptionRecord{ReportCount: len(w.Artifacts), Record: last}
	if err := f.s.commit(w, record); err != nil {
		t.Fatal(err)
	}
	f.open()
	view := exceptionResponse(t, request(f.h, "GET", f.route+"/exception"))
	if view.Active || view.Version != 1 || view.OwnerRef != "team-current" || len(view.History) != 1 {
		t.Fatalf("legacy exception lost or granted to new owner %+v", view)
	}
	f.call("admin", "POST", f.route+"/exception", string(raw), 409)
}
