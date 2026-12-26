package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/caseimpact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

func currentTicket(t *testing.T, s *session, h http.Handler, raw []byte) ticket.Report {
	t.Helper()
	before := s.read()
	unchanged := func(w snapshot) []byte {
		return ticketJSON(t, []any{w.Cases, w.Artifacts, w.assignments, w.history, w.summaries, w.notices(principal{Name: "local", Role: "admin"}), w.inbox.seen[reader{"local", "admin"}], w.audit})
	}
	state := unchanged(before)
	res := protectedRequest(h, "", "POST", ticketAPI+"current", string(raw))
	var r ticket.Report
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &r) != nil {
		t.Fatal(res.Code, res.Body)
	}
	if after := s.read(); before.head != after.head || before.sequence != after.sequence || !bytes.Equal(state, unchanged(after)) ||
		!reflect.DeepEqual(before.analyses, after.analyses) {
		t.Fatal("ticket request changed the journal, inbox or workspace")
	}
	return r
}

func TestTicketCurrentFollowsTheExistingCaseWithoutChangingIt(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	raw := ticketGet(t, h, "template/default")
	empty := currentTicket(t, s, h, raw)
	if empty.Summary.Pending != 3 || empty.Business != nil {
		t.Fatal("isolated example leaked into current workspace")
	}
	for _, row := range empty.Deployments {
		if row.Reason != "case_missing" || row.CaseDigest != "" {
			t.Fatal("invented original case")
		}
	}
	var id, digest string
	for _, step := range []struct {
		name     string
		expected ticket.Summary
	}{
		{"discovery", ticket.Summary{Bindings: 3, Affected: 2, Pending: 1}},
		{"upgrade", ticket.Summary{Bindings: 3, Verified: 1, Affected: 1, Pending: 1}},
		{"rollback", ticket.Summary{Bindings: 3, Reopened: 1, Affected: 1, Pending: 1}},
	} {
		if res := request(h, "POST", "/api/advisories/sample/"+step.name); res.Code != 200 {
			t.Fatal(step.name, res.Body)
		}
		if step.name == "discovery" {
			chosen := subjectID(t, s, "mcp-live")
			stamp := s.read().inbox.changed[chosen]
			if status, _ := s.recordRead(principal{Name: "local", Role: "admin"}, chosen, stamp.Revision); status != 200 {
				t.Fatal("seed read progress")
			}
		}
		r := currentTicket(t, s, h, raw)
		if r.Summary != step.expected || r.External.State != "done" || r.Business != nil {
			t.Fatal(step.name, r.Summary, r.Deployments)
		}
		live := r.Deployments[0]
		if id != "" && live.CaseID != id || live.CaseDigest == digest || live.CaseDigest == "" {
			t.Fatal("incorrect case identity or stale history")
		}
		id, digest = live.CaseID, live.CaseDigest
		if got := currentTicket(t, s, h, ticketGet(t, h, "template/missing")); got.External.State != "unconfirmed" || !reflect.DeepEqual(r.Deployments, got.Deployments) {
			t.Fatal("ticket gap reset the case")
		}
		if blocked := currentTicket(t, s, h, ticketGet(t, h, "template/revoked")); blocked.Binding != nil || len(blocked.Deployments) != 0 || blocked.Business != nil {
			t.Fatal("revoked grant exposed prior results")
		}
	}
	if c := s.read().byID[id]; len(c.Events) != 3 || c.Lifecycle.Round != 2 || c.Decision != "reopened" {
		t.Fatal("original history missing")
	}
}

func TestTicketCurrentDropsWithdrawnAndChangedCaseImpact(t *testing.T) {
	s, data := startCaseImpact(t)
	h := s.handler(localHost)
	exchange := ticketGet(t, h, "template/paired")
	got := currentTicket(t, s, h, exchange)
	assertTicketPair(t, got)
	if !bytes.Equal(ticketJSON(t, got), bytes.TrimSpace(ticketGet(t, h, "example/paired"))) {
		t.Fatal("case context differed from offline evaluation")
	}
	var wrongClock ticket.Input
	if err := json.Unmarshal(exchange, &wrongClock); err != nil {
		t.Fatal(err)
	}
	wrongClock.KnownAt = wrongClock.KnownAt.Add(time.Second)
	if moved := currentTicket(t, s, h, ticketJSON(t, wrongClock)); moved.Business != nil || moved.Summary != got.Summary {
		t.Fatal("borrowed calls outside their verified knowledge horizon")
	}
	for _, left := range []int{1, 0} {
		old := s.read().analysisView("impact")
		raw := caseMapping(t, data["impact"], func(in *caseimpact.Input) { in.Approvals = in.Approvals[:left] })
		if res := submitDependent(h, "impact", old.Revision, old.Dependency, raw); res.Code != 200 {
			t.Fatal(res.Body)
		}
		after := currentTicket(t, s, h, exchange)
		active := 0
		for _, row := range after.Deployments {
			if len(row.Calls) > 0 {
				active++
			}
		}
		if after.Summary != got.Summary || active != left || left == 0 && after.Business != nil || left == 1 && (after.Business == nil || after.Business.Calls != 2) {
			t.Fatal("withdrawn mapping survived or rewriting removed case facts", left, after)
		}
	}
}

func TestTicketTransientEvidenceCannotSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	for _, plan := range s.exercises(s.read()) {
		if plan.ID == "mcp" {
			if res := protectedRequest(h, "", "POST", "/api/exercises/mcp", exerciseBody(plan)); res.Code != 200 {
				t.Fatal(res.Body)
			}
		}
	}
	raw := ticketGet(t, h, "template/paired")
	prior := currentTicket(t, s, h, raw)
	assertTicketPair(t, prior)
	head := s.read().head
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	again, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	after := currentTicket(t, again, again.handler(localHost), raw)
	if again.read().head != head || after.Business != nil || after.Summary != prior.Summary {
		t.Fatal("restored transient business effects or discarded cases")
	}
	for i, d := range after.Deployments {
		if len(d.Calls) != 0 || d.CaseDigest != prior.Deployments[i].CaseDigest {
			t.Fatal("incorrect recovered evidence")
		}
	}
}

func TestTicketRoutesRejectAssignmentsAndScopeViolations(t *testing.T) {
	policy, tokens := makePolicy(t)
	s, err := newSession("", policy)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	raw, err := ticketFixture("default")
	if err != nil {
		t.Fatal(err)
	}
	body := string(ticketJSON(t, raw))
	check := func(role, method, path, data string, want int) {
		t.Helper()
		res := protectedRequest(h, tokens[role], method, path, data)
		if res.Code != want || want != 200 && strings.Contains(res.Body.String(), "mcp-live") {
			t.Fatalf("%s %s expected %d got %d", role, path, want, res.Code)
		}
	}
	for _, path := range []string{"example/default", "template/default", "template/bundle-paired", "current"} {
		method, data := "GET", ""
		if path == "current" {
			method, data = "POST", body
		}
		check("", method, ticketAPI+path, data, 401)
		check("viewer", method, ticketAPI+path, data, 403)
		for _, role := range []string{"operator", "reviewer", "admin"} {
			check(role, method, ticketAPI+path, data, 200)
		}
		if res := protectedRequest(Workspace{}.Handler(localHost), "", method, ticketAPI+path, data); res.Code != 404 {
			t.Fatal("fixed report server exposed interactive route", path, res.Code)
		}
	}
	check("viewer", "HEAD", "/api/%74ickets/template/default", "", 403)
	check("admin", "GET", "/api/analysis/ticket/sample", "", 404)
	check("admin", "POST", "/api/analysis/ticket/upload", body, 404)
	check("admin", "GET", ticketAPI+"example/unsupported", "", 404)
	check("admin", "GET", ticketAPI+"template/unsupported", "", 404)
	check("admin", "GET", ticketAPI+"template/default?file=x", "", 400)
	check("admin", "POST", ticketAPI+"current", strings.Replace(body, "example-enterprise", "other", 1), 403)
	check("admin", "POST", ticketAPI+"current", strings.Repeat(" ", ticket.MaxBytes+1), 400)
	check("admin", "POST", ticketAPI+"current", string(ticketModule().sample()), 400)
	check("admin", "POST", ticketAPI+"current", strings.Replace(body, `"deliveries"`, `"reports":[],"deliveries"`, 1), 400)
	if s.read().sequence != 0 {
		t.Fatal("template or rejected input created work")
	}
	check("admin", "POST", "/api/advisories/sample/upgrade", "", 200)
	id := subjectID(t, s, "mcp-secondary")
	cmd := assignmentCommand{Action: "assign", Assignee: "local-admin", Reference: "demo-assignment", Due: time.Now().UTC().Add(time.Hour)}
	check("admin", "POST", "/api/cases/"+id+"/handoff", string(ticketJSON(t, cmd)), 200)
	before := s.read()
	check("operator", "POST", ticketAPI+"current", body, 403)
	check("reviewer", "POST", ticketAPI+"current", body, 200)
	if s.read().head != before.head {
		t.Fatal("ticket rewrote assignment")
	}
	other, err := readPolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	other.Scope.Region = "different"
	if err := os.WriteFile(policy, ticketJSON(t, other), 0600); err != nil {
		t.Fatal(err)
	}
	outside, err := newSession("", policy)
	if err != nil {
		t.Fatal(err)
	}
	defer outside.close()
	h = outside.handler(localHost)
	check("admin", "POST", ticketAPI+"current", body, 403)
	check("admin", "GET", ticketAPI+"example/default", "", 403)
	check("admin", "GET", ticketAPI+"template/bundle-paired", "", 403)
}
