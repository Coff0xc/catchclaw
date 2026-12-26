package workbench

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"
)

// Keep the wire format used by the list and the case form distinct from
// the current assignment. History is also the optimistic write cursor.
func roundView(f *deliveryFixture, round uint64, active string) caseView {
	f.t.Helper()
	var list workspaceView
	var detail caseView
	if json.Unmarshal(f.call("operator", "GET", "/api/cases", "", 200), &list) != nil ||
		json.Unmarshal(f.call("operator", "GET", f.route, "", 200), &detail) != nil ||
		detail.Case == nil || detail.Lifecycle == nil || detail.Lifecycle.Round != round {
		f.t.Fatal("missing case round")
	}
	i := slices.IndexFunc(list.Cases, func(c Summary) bool { return c.ID == f.id })
	if i < 0 || list.Cases[i].Lifecycle == nil || list.Cases[i].Lifecycle.Round != round ||
		len(detail.Handoffs) == 0 || list.Assignments[f.id] != detail.Handoffs[0] {
		f.t.Fatal("list and detail disagree about round or latest assignment version")
	}
	w := f.s.read()
	item, current := w.currentHandoff(w.byID[f.id])
	if current != (active != "") || current && (item.Assignee != active || item != detail.Handoffs[0]) {
		f.t.Fatal("unexpected live assignment")
	}
	var brief caseBrief
	if json.Unmarshal(f.call("admin", "GET", f.route+"/brief", "", 200), &brief) != nil || brief.Assignee != active {
		f.t.Fatal("summary and current assignment disagree")
	}
	return detail
}

func TestCurrentRoundReopen(t *testing.T) {
	for _, tc := range []struct {
		subject, mode, first, next string
		accept                     bool
	}{
		{"mcp-live", "local", "previous-team", "next-team", true},
		{"mcp-live", "protected", "local-operator", "local-admin", false},
		{"support-mcp", "local", "previous-team", "next-team", false},
		{"support-mcp", "owner", "local-operator", "local-operator", true},
	} {
		t.Run(tc.subject+"/"+tc.mode, func(t *testing.T) {
			f := &deliveryFixture{t: t, dir: t.TempDir()}
			if tc.mode == "owner" {
				f = ownerWorkflow(t)
			} else {
				if tc.mode == "protected" {
					f.policy, f.key = makePolicy(t)
				}
				f.open()
				t.Cleanup(func() { _ = f.s.close() })
				if tc.subject == "mcp-live" {
					f.call("operator", "POST", "/api/advisories/sample/discovery", "", 200)
				} else {
					ownerCommand(f, "operator", `{"action":"change","request_id":"round-check"}`, 200)
				}
				f.id = subjectID(t, f.s, tc.subject)
				f.route = "/api/cases/" + f.id
			}
			f.assign(0, tc.first)
			if tc.accept {
				f.call("operator", "POST", f.route+"/handoff", `{"action":"acknowledge","version":1,"reference":"accepted"}`, 200)
			}
			before := roundView(f, 1, tc.first)
			history := before.Handoffs
			version := history[0].Version
			if before.Delivery == nil || before.Delivery.Accepted != tc.accept {
				t.Fatal("first round assignment missing")
			}
			if tc.subject == "mcp-live" {
				f.call("operator", "POST", "/api/advisories/sample/upgrade", "", 200)
				f.call("operator", "POST", "/api/advisories/sample/rollback", "", 200)
			} else {
				ownerCommand(f, "operator", `{"action":"repair"}`, 200)
				ownerCommand(f, "operator", `{"action":"follow"}`, 200)
			}
			pending := func() {
				t.Helper()
				v := roundView(f, 2, "")
				d := v.Delivery
				if !slices.Equal(v.Handoffs, history) || d == nil || d.State != "assignment" ||
					!d.Assigned.IsZero() || d.Accepted || !d.Received.IsZero() {
					t.Fatal("old assignment or receipt carried into recurrence")
				}
				if tc.mode == "owner" {
					if d.Owner == nil || d.Owner.Current || !d.Owner.CanAssign || d.Owner.CanAccept ||
						!d.Owner.RepairDue.IsZero() || d.Owner.Recipient != tc.next {
						t.Fatal("current mandate missing or stale deadline inherited")
					}
				} else if d.Owner != nil {
					t.Fatal("unexpected owner mandate")
				}
			}
			pending()
			f.open()
			pending()
			f.call("operator", "POST", f.route+"/handoff", fmt.Sprintf(`{"action":"acknowledge","version":%d,"reference":"old-round"}`, version), 409)
			cmd := assignmentCommand{Action: "assign", Reference: "next-round", Assignee: tc.next, Due: history[0].Due.Add(time.Hour)}
			assign := func(expected int) {
				t.Helper()
				body, err := json.Marshal(cmd)
				if err != nil {
					t.Fatal(err)
				}
				f.call("admin", "POST", f.route+"/handoff", string(body), expected)
			}
			assign(409) // Restarting the version at zero must not overwrite history.
			cmd.Version = version
			// The old version can be current while the old round is stale.
			previous := uint64(1)
			cmd.ExpectedRound = &previous
			assign(409)
			pending()
			current := uint64(2)
			cmd.ExpectedRound = &current
			assign(200)
			assign(409) // A second tab still has the earlier version.
			f.open()
			after := roundView(f, 2, tc.next)
			first := after.Handoffs[0]
			if first.Version != version+1 || first.Round != 2 || first.Status != "assigned" ||
				first.Due != cmd.Due || !slices.Equal(after.Handoffs[1:], history) ||
				after.Delivery == nil || after.Delivery.Assigned.IsZero() || after.Delivery.Accepted {
				t.Fatal("new assignment or prior history lost")
			}
			if tc.mode == "owner" && (after.Delivery.Owner == nil || !after.Delivery.Owner.CanAccept || !after.Delivery.Owner.Current) {
				t.Fatal("new authorized assignment cannot be accepted")
			}
		})
	}
}

func TestCurrentRoundUncertainOnly(t *testing.T) {
	f := ownerWorkflow(t)
	check := func(eligible, uncertain int) {
		t.Helper()
		s := getOverview(t, f.h, f.key["operator"]).Delivery
		if s == nil || s.Rows == nil || len(s.Rows) != eligible || s.Uncertain != uncertain ||
			s.Received != 0 || s.Exercises != 0 || s.FromPublication != nil || s.FromObservation != nil {
			t.Fatalf("wrong populations or invented timing: %+v", s)
		}
		if getOverview(t, f.h, f.key["viewer"]).Delivery != nil {
			t.Fatal("viewer received managed delivery counts")
		}
	}
	check(2, 1)
	ownerCommand(f, "operator", `{"action":"repair"}`, 200)
	check(0, 1)
	f.open()
	check(0, 1)
	ownerCommand(f, "operator", `{"action":"follow"}`, 200)
	check(1, 2)
}
