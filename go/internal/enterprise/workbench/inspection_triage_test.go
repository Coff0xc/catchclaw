package workbench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func inspectionURL(ref inspectionRef) string {
	return "/api/checks?" + url.Values{"inspection": {ref.ID}, "version": {ref.Version}}.Encode()
}

func inspectionSelection(t *testing.T, h http.Handler, token string, ref inspectionRef, code int) {
	t.Helper()
	url := inspectionURL(ref)
	res := protectedRequest(h, token, "GET", url, "")
	if res.Code != code || strings.Contains(url, "PAY-421") || strings.Contains(url, "team-payments") {
		t.Fatalf("pinned read got %d, expected %d", res.Code, code)
	}
	if code != 200 {
		if strings.Contains(res.Body.String(), "PAY-421") || strings.Contains(res.Body.String(), ref.ID) {
			t.Fatal("stale selection disclosed a replacement")
		}
		return
	}
	var v checkView
	if json.Unmarshal(res.Body.Bytes(), &v) != nil || v.Inspection == nil || !v.ValidEnvelope() {
		t.Fatal("missing exact check")
	}
	version, err := evidence.HashValue(v.Inspection)
	if err != nil || ref.Version != version || !slices.ContainsFunc(v.Inspection.Handoffs, func(r dispatch.InspectionHandoff) bool {
		return r.ID == ref.ID && r.Kind == ref.Kind && r.SinceRound == ref.SinceRound
	}) {
		t.Fatal("checked evidence and selected link differ")
	}
}

func inspectionRows(t *testing.T, h http.Handler, opened, retained int) map[string]inspectionRef {
	t.Helper()
	home := getOverview(t, h, "")
	page := readTriage(t, h, triageFilter{Domain: "inspection"})
	q := home.Inspection
	if q == nil || q.Unavailable || q.Opened != opened || q.Retained != retained ||
		q.Round != home.Checks.Round || home.Checks.Inspection != nil || page.Inspection == nil ||
		*page.Inspection != q.inspectionSummary || page.Matched != opened+retained || !reflect.DeepEqual(q.Rows, page.Rows) {
		t.Fatalf("different home and page results, want %d opened + %d retained, got %+v", opened, retained, page.Inspection)
	}
	rows := map[string]inspectionRef{}
	for _, r := range page.Rows {
		if r.Handoff == nil || r.Domain != "inspection" || r.CaseID != "" || r.TargetID != "" || r.Priority != nil ||
			r.At.IsZero() || r.KnownAt.IsZero() || r.Assignee == "" || !evidence.IsHash(r.Handoff.ID) ||
			!evidence.IsHash(r.Handoff.Version) || rows[r.Subject].ID != "" {
			t.Fatal("invented case or missing handoff metadata", r.Subject)
		}
		rows[r.Subject] = *r.Handoff
	}
	if len(rows) != opened+retained {
		t.Fatal("missing assignments")
	}
	return rows
}

func TestInspectionTriageAccessAndSeparation(t *testing.T) {
	policy, users := makePolicy(t)
	s, err := newSession("", policy)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	op := users["operator"]
	if got := postedCheck(h, op, "/api/checks", inspectAction(t, h, op, dispatch.IncludeChecks)); got.Code != 200 {
		t.Fatal(got.Code)
	}
	before := s.read()
	base := getOverview(t, h, op)
	if base.Inspection == nil || len(base.Notices) != 5 || len(before.Cases) != 5 || len(before.assignments) != 0 ||
		base.Checks.Coverage.Total != 5 || base.Checks.Coverage.Unclaimed != 1 || base.Checks.Coverage.Pending != 1 ||
		base.Checks.OwnerDelivery != nil || len(base.Analyses) != 0 || len(base.Inspection.Rows) != 5 {
		t.Fatal("handoffs changed ingress coverage, notices or analysis windows")
	}
	pay := base.Inspection.Rows[0]
	if pay.Subject != "PAY-421" || pay.Assignee != "team-payments" || pay.Group != "business" || pay.Handoff == nil || pay.Handoff.Kind != "refund" {
		t.Fatal("business handoff missing")
	}
	for _, role := range []string{"viewer", "operator", "reviewer", "admin"} {
		token := users[role]
		for _, path := range []string{"/api/home", "/api/triage", "/api/cases"} {
			res := protectedRequest(h, token, "GET", path, "")
			body := res.Body.String()
			if res.Code != 200 || strings.Contains(body, "PAY-421") != (path != "/api/cases") {
				t.Fatal(role, path, "not available within the expected view")
			}
			for _, field := range []string{`"gross_minor":`, `"payment":`, `"transactions":`, `"historical_excess_minor":`, `"selection":`, `"basis":`, `"effective_revision":`, `"report_digest":`} {
				if strings.Contains(body, field) {
					t.Fatal("detailed check data reached the queue", path, field)
				}
			}
		}
		res := protectedRequest(h, token, "POST", "/api/triage", `{"search":" TEAM-Payments ","group":"business"}`)
		var page triagePage
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &page) != nil || page.Cases != 5 || page.Signals != 0 ||
			len(page.Windows) != len(modules) || page.Matched != 1 || !reflect.DeepEqual(page.Rows, []triageRow{pay}) {
			t.Fatal("filtered scope or role mismatch", role)
		}
		inspectionSelection(t, h, token, *pay.Handoff, 200)
	}
	for _, path := range []string{"/api/home", "/api/triage", inspectionURL(*pay.Handoff)} {
		if protectedRequest(h, "", "GET", path, "").Code != 401 {
			t.Fatal("anonymous read", path)
		}
	}
	if postedCheck(h, users["viewer"], "/api/checks", `{"action":"manual"}`).Code != 403 ||
		protectedRequest(h, users["viewer"], "GET", "/api/reports/r1", "").Code != 403 {
		t.Fatal("read access granted raw material or actions")
	}
	if !reflect.DeepEqual(base.Notices, getOverview(t, h, op).Notices) || s.read().head != before.head || s.read().sequence != before.sequence {
		t.Fatal("reading changed the workspace or inbox")
	}
	p, err := readPolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	for i, u := range p.Users {
		if u.Role == "viewer" {
			p.Users[i].Revoked = true
		}
	}
	raw, err := json.Marshal(p)
	if err != nil || os.WriteFile(policy, raw, 0600) != nil {
		t.Fatal("consent fixture")
	}
	for _, path := range []string{"/api/home", "/api/triage", inspectionURL(*pay.Handoff)} {
		if protectedRequest(h, users["viewer"], "GET", path, "").Code != 401 {
			t.Fatal("revoked reader")
		}
	}
	inspectionSelection(t, h, users["reviewer"], *pay.Handoff, 200)
	p.Scope.Region = "not-registered"
	raw, err = json.Marshal(p)
	if err != nil || os.WriteFile(policy, raw, 0600) != nil {
		t.Fatal("foreign policy fixture")
	}
	foreign, err := newSession("", policy)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.close()
	out := foreign.handler(localHost)
	if getOverview(t, out, users["reviewer"]).Inspection != nil {
		t.Fatal("inspection queue crossed the registered region")
	}
	inspectionSelection(t, out, users["reviewer"], *pay.Handoff, 404)
	var unavailable triagePage
	result := protectedRequest(out, users["reviewer"], "POST", "/api/triage", `{"domain":"inspection"}`)
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &unavailable) != nil ||
		unavailable.Inspection == nil || !unavailable.Inspection.Unavailable || unavailable.Matched != 0 {
		t.Fatal("foreign source treated as available")
	}
}

func TestInspectionTriageDoesNotSign(t *testing.T) {
	f := ownerWorkflow(t)
	ownerCommand(f, "operator", inspectAction(t, f.h, f.key["operator"], dispatch.IncludeChecks), 200)
	brief := ownerOpen(f, "operator")
	for confirmed := 0; confirmed <= 1; confirmed++ {
		if confirmed == 1 {
			f.call("operator", "POST", f.route+"/receipt", receiptBody(brief), 200)
		}
		before := f.s.read()
		home := getOverview(t, f.h, f.key["viewer"])
		if home.Inspection == nil || len(home.Inspection.Rows) != 5 || home.Checks.OwnerDelivery == nil ||
			home.Checks.OwnerDelivery.Total != 2 || home.Checks.OwnerDelivery.Confirmed != confirmed || home.Checks.OwnerDelivery.Unmapped != 1 {
			t.Fatal("inspection handoffs changed owner denominators")
		}
		for _, r := range home.Inspection.Rows {
			inspectionSelection(t, f.h, f.key["operator"], *r.Handoff, 200)
		}
		var page triagePage
		res := f.call("viewer", "POST", "/api/triage", `{"domain":"inspection"}`, 200)
		if json.Unmarshal(res, &page) != nil || page.Matched != 5 || !reflect.DeepEqual(page.Rows, home.Inspection.Rows) ||
			ownerStats(f, "operator").Confirmed != confirmed || f.s.read().head != before.head {
			t.Fatal("queue reads altered a signed receipt or granted acceptance")
		}
	}
}

// No separate scheduling switch or timer is required. Restart must reproduce
// the same links until the underlying publication changes.
func TestInspectionTriageReconcileAndRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s != nil {
			_ = s.close()
		}
	})
	h := s.handler(localHost)
	assertOrdinary := func() {
		t.Helper()
		res := request(h, "GET", "/api/triage")
		want, err := json.Marshal(s.read().triage(triageFilter{}))
		if err != nil || !bytes.Equal(bytes.TrimSpace(res.Body.Bytes()), want) || strings.Contains(res.Body.String(), "inspection_queue") ||
			getOverview(t, h, "").Inspection != nil {
			t.Fatal("ingress-only response or cursor changed")
		}
		if page := readTriage(t, h, triageFilter{Domain: "inspection"}); page.Inspection == nil || !page.Inspection.Unavailable || page.Matched != 0 {
			t.Fatal("missing inspection treated as reviewed")
		}
	}
	assertOrdinary()
	start := strings.TrimSuffix(inspectAction(t, h, "", dispatch.IncludeChecks), "}") + `,"request_id":"first-combined"}`
	initial := checkCommand(t, h, start)
	first := inspectionRows(t, h, 5, 0)
	before := s.read().sequence
	if !reflect.DeepEqual(first, inspectionRows(t, h, 5, 0)) || !reflect.DeepEqual(checkCommand(t, h, start).Inspection, initial.Inspection) || s.read().sequence != before {
		t.Fatal("retry changed assignments")
	}
	for _, ref := range first {
		inspectionSelection(t, h, "", ref, 200)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h = s.handler(localHost)
	if !reflect.DeepEqual(first, inspectionRows(t, h, 5, 0)) || getInspection(t, h, "").Enabled {
		t.Fatal("restart changed the plan")
	}
	inspectionSelection(t, h, "", first["PAY-421"], 200)

	checkCommand(t, h, `{"action":"manual"}`)
	held := inspectionRows(t, h, 0, 5)
	for name, ref := range first {
		if held[name].ID != ref.ID || held[name].Version == ref.Version {
			t.Fatal("new round reused an old link", name)
		}
	}
	inspectionSelection(t, h, "", first["PAY-421"], 409)

	v := checkCommand(t, h, `{"action":"repair"}`)
	repaired := inspectionRows(t, h, 0, 4)
	if repaired["mcp-live"].ID != "" || repaired["PAY-421"].ID != first["PAY-421"].ID || repaired["mcp-secondary"].ID != first["mcp-secondary"].ID {
		t.Fatal("repair closed unrelated work")
	}
	if page := readTriage(t, h, triageFilter{Domain: "inspection", Search: "mcp-live"}); page.Matched != 0 {
		t.Fatal("retired handoff remained searchable")
	}
	inspectionSelection(t, h, "", held["mcp-live"], 409)
	inspectionSelection(t, h, "", held["mcp-secondary"], 409)
	inspectionSelection(t, h, "", repaired["mcp-secondary"], 200)
	follow := checkCommand(t, h, `{"action":"follow"}`)
	again := inspectionRows(t, h, 1, 4)
	if again["mcp-live"].SinceRound != 4 || again["mcp-live"].ID == first["mcp-live"].ID ||
		again["PAY-421"].ID != first["PAY-421"].ID || again["PAY-421"].SinceRound != 1 || v.Round+1 != follow.Round {
		t.Fatal("recurrence did not open independent work")
	}
	events := map[string]int{}
	for _, e := range follow.Events {
		events[e.Kind]++
	}
	if events["inspection_assigned"] != 6 || events["inspection_superseded"] != 1 || events["inspection_refreshed"] != 4 || events["inspection_checked"] != 4 {
		t.Fatal("inspection timeline changed", events)
	}
	inspectionSelection(t, h, "", first["mcp-live"], 409)
	inspectionSelection(t, h, "", again["mcp-live"], 200)

	checkCommand(t, h, inspectAction(t, h, "", dispatch.IngressOnly))
	assertOrdinary()
	inspectionSelection(t, h, "", again["PAY-421"], 409)
	checkCommand(t, h, inspectAction(t, h, "", dispatch.IncludeChecks))
	resumed := inspectionRows(t, h, 5, 0)
	inspectionSelection(t, h, "", again["PAY-421"], 409)
	inspectionSelection(t, h, "", resumed["PAY-421"], 200)
	checkCommand(t, h, `{"action":"revoke"}`)
	assertOrdinary()
	inspectionSelection(t, h, "", resumed["PAY-421"], 409)
	checkCommand(t, h, `{"action":"resume"}`)
	assertOrdinary()
	inspectionSelection(t, h, "", resumed["PAY-421"], 409)
}

func TestInspectionTriageScopePagesAndFreshness(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	triageExamples(t, s)
	original := readTriage(t, h, triageFilter{Search: "T-17"})
	checkCommand(t, h, inspectAction(t, h, "", dispatch.IncludeChecks))
	current := readTriage(t, h, triageFilter{})
	native := s.read().triage(triageFilter{})
	if current.Matched != native.Matched+5 || len(current.Rows) != triageSize || current.Cases != native.Cases ||
		current.Signals != native.Signals || current.Prioritized != native.Prioritized || current.Gaps != native.Gaps+1 ||
		!reflect.DeepEqual(current.Windows, native.Windows) || original.Matched == 0 ||
		!reflect.DeepEqual(readTriage(t, h, triageFilter{Search: "T-17"}).Rows, original.Rows) {
		t.Fatal("mixed in a case, analysis or temporary task")
	}
	rows := slices.Clone(current.Rows)
	for n := 1; len(rows) < current.Matched; n++ {
		part := readTriage(t, h, triageFilter{Revision: current.Revision, Page: n})
		if len(part.Rows) == 0 || part.Matched != current.Matched || part.Revision != current.Revision {
			t.Fatal("stale or missing page")
		}
		rows = append(rows, part.Rows...)
	}
	var extra []triageRow
	last := -1
	for _, row := range rows {
		if row.band() < last {
			t.Fatal("urgency out of order")
		}
		last = row.band()
		if row.Handoff != nil {
			extra = append(extra, row)
		}
	}
	if len(rows) != current.Matched || !reflect.DeepEqual(extra, getOverview(t, h, "").Inspection.Rows) {
		t.Fatal("pages duplicated or lost a handoff")
	}
	scope := extra[0].Scope
	for _, tc := range []struct {
		group, search string
		matched       int
	}{
		{"business", "pay-421", 1}, {"business", " team-Payments ", 1}, {"risk", "", 3}, {"risk", "team-returns", 1},
		{"incomplete", "platform-team", 1}, {"risk", "PAY-421", 0}, {"", "payments-agent", 0}, {"", "prod-sim", 5},
	} {
		got := readTriage(t, h, triageFilter{Domain: "inspection", Group: tc.group, Search: tc.search, Scope: &scope})
		if got.Matched != tc.matched {
			t.Fatalf("filter %+v got %d", tc, got.Matched)
		}
	}
	for _, wrong := range []boundary{{"foreign", scope.Region, scope.Environment}, {scope.TenantID, "elsewhere", scope.Environment}, {scope.TenantID, scope.Region, "other"}} {
		if got := readTriage(t, h, triageFilter{Scope: &wrong, Domain: "inspection"}); got.Matched != 0 {
			t.Fatal("crossed scope")
		}
	}
	req := fmt.Sprintf(`{"revision":%q,"page":1}`, current.Revision)
	checkCommand(t, h, `{"action":"repair"}`)
	if res := protectedRequest(h, "", "POST", "/api/triage", req); res.Code != 409 {
		t.Fatal("cursor reused across repair")
	}
}

func TestInspectionTriageUnavailable(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	state := checkCommand(t, h, inspectAction(t, h, "", dispatch.IncludeChecks))
	page := readTriage(t, h, triageFilter{Domain: "inspection"})
	ref := *page.Rows[0].Handoff
	path := inspectionURL(ref)
	for _, p := range []string{path + "&version=again", path + "&inspection=again", path + "&raw=1", "/api/checks?inspection=PAY-421", strings.Replace(path, ref.ID[8:], "other", 1)} {
		if res := protectedRequest(h, "", "GET", p, ""); res.Code != 409 {
			t.Fatal("unbound read selected current checks")
		}
	}
	if request(Workspace{}.Handler(localHost), "GET", path).Code != 404 {
		t.Fatal("static mode started scheduling")
	}

	// A failed tick can make links unavailable with no new journal entry.
	// The list still carries the existing cases and displays no stale target.
	s.mu.Lock()
	s.checkError = true
	s.mu.Unlock()
	held := readTriage(t, h, triageFilter{})
	home := getOverview(t, h, "")
	if held.Cases != 5 || held.Matched != 5 || held.Inspection == nil || !held.Inspection.Unavailable ||
		home.Inspection == nil || !home.Inspection.Unavailable || len(home.Inspection.Rows) != 0 || home.Checks.Inspection != nil {
		t.Fatal("scheduler failure presented as success")
	}
	inspectionSelection(t, h, "", ref, 409)
	if res := protectedRequest(h, "", "POST", "/api/triage", fmt.Sprintf(`{"revision":%q}`, page.Revision)); res.Code != 409 {
		t.Fatal("a cursor survived a change of availability")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkError = false
	if s.inspectionQueueLocked(principal{}) != nil {
		t.Fatal("missing principal")
	}
	p := principal{Role: "viewer"}
	s.checkState.Inspection = state.Inspection
	// Simulate a same-round refresh. The old evidence link cannot select
	// a retained assignment just because its ID and the round are identical.
	state.Inspection.Report.Checks[2].Items[0].Payment.GrossMinor++
	if q := s.inspectionQueueLocked(p); q.matches(url.Values{"inspection": {ref.ID}, "version": {ref.Version}}) {
		t.Fatal("link did not bind the evidence")
	}
	state.Inspection.Handoffs[0].Assignee = "different-team"
	if q := s.inspectionQueueLocked(p); !q.Unavailable || len(q.Rows) != 0 {
		t.Fatal("partial handoff join")
	}
}

func TestInspectionTriageConcurrentRound(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	checkCommand(t, h, inspectAction(t, h, "", dispatch.IncludeChecks))
	before := readTriage(t, h, triageFilter{})
	first := getOverview(t, h, "")
	var wg sync.WaitGroup
	type observation struct {
		path string
		code int
		data []byte
	}
	results := make(chan observation, 24)
	start := make(chan struct{})
	for range 12 {
		for _, path := range []string{"/api/home", "/api/triage"} {
			wg.Go(func() {
				<-start
				res := request(h, "GET", path)
				results <- observation{path, res.Code, res.Body.Bytes()}
			})
		}
	}
	close(start)
	checkCommand(t, h, `{"action":"repair"}`)
	wg.Wait()
	close(results)
	after := readTriage(t, h, triageFilter{})
	last := getOverview(t, h, "")
	for result := range results {
		if result.code != 200 {
			t.Fatal(result.code)
		}
		if result.path == "/api/triage" {
			var page triagePage
			if json.Unmarshal(result.data, &page) != nil || !reflect.DeepEqual(before, page) && !reflect.DeepEqual(after, page) {
				t.Fatal("page mixed two publications")
			}
			continue
		}
		var home workspaceView
		if json.Unmarshal(result.data, &home) != nil || home.Overview == nil || home.Overview.Inspection == nil {
			t.Fatal("missing home")
		}
		want := first
		if home.Overview.Checks.Round == last.Checks.Round {
			want = last
		}
		if home.Overview.Checks.Round != want.Checks.Round || !reflect.DeepEqual(home.Overview.Inspection, want.Inspection) ||
			!reflect.DeepEqual(home.Overview.Notices, want.Notices) {
			t.Fatal("home mixed cases and inspection rounds")
		}
	}
}
