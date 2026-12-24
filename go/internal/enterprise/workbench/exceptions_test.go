package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exceptions"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func exceptionResponse(t *testing.T, res *httptest.ResponseRecorder) exceptions.Report {
	t.Helper()
	var r exceptions.Report
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &r) != nil || r.Schema != exceptions.Schema {
		t.Fatalf("exception response %d: %.120s", res.Code, res.Body.String())
	}
	return r
}

func exceptionSample(t *testing.T, h http.Handler, token, path, scenario string) string {
	t.Helper()
	res := protectedRequest(h, token, "GET", path+"/example/"+scenario, "")
	var in exceptions.Input
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &in) != nil || in.Schema != exceptions.InputSchema {
		t.Fatalf("exception sample %d: %.120s", res.Code, res.Body.String())
	}
	return res.Body.String()
}

func TestExceptionImportRestartAndCaseChange(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	files := testSamples(t)
	if request(h, "POST", "/api/reports", files[1]).Code != 200 {
		t.Fatal("case load")
	}
	id := subjectID(t, s, "support-mcp")
	path := "/api/cases/" + id + "/exception"
	start := s.read()
	initial := exceptionResponse(t, request(h, "GET", path))
	if initial.State != "none" || !initial.Eligible || initial.OwnerRef != "team-support-mcp" || initial.AssigneeRef != initial.OwnerRef || initial.Acknowledged {
		t.Fatalf("initial status %+v", initial)
	}
	post := func(raw string) *httptest.ResponseRecorder { return protectedRequest(h, "", "POST", path, raw) }
	raw := exceptionSample(t, h, "", path, "accepted")
	if s.read().head != start.head {
		t.Fatal("fixture unexpectedly published")
	}
	first := exceptionResponse(t, post(raw))
	if !first.Active || first.Version != 1 || len(first.Incidents) != 1 || !reflect.DeepEqual(start.Cases, s.read().Cases) {
		t.Fatalf("exception altered original risk or hid incident %+v", first)
	}
	head := s.read().head
	if retry := exceptionResponse(t, post(raw)); retry.Version != first.Version || retry.ExpiresAt != first.ExpiresAt || head != s.read().head {
		t.Fatal("retry modified state or extended approval")
	}
	var input exceptions.Input
	if err := json.Unmarshal([]byte(raw), &input); err != nil {
		t.Fatal(err)
	}
	input.Version = 1
	input.KnownAt = input.At.Add(time.Nanosecond)
	input.Incident.State = "closed"
	tampered, _ := json.Marshal(input)
	if post(string(tampered)).Code != 400 || post(strings.Repeat("x", exceptions.MaxInputBytes+1)).Code != 400 ||
		post(`{"body":"private"}`).Code != 400 || head != s.read().head {
		t.Fatal("invalid upload changed state")
	}
	if request(h, "GET", path+"/example/arbitrary").Code != 404 || request(h, "GET", "/api/cases/missing/exception").Code != 404 {
		t.Fatal("unknown fixture or case accepted")
	}
	stale := exceptionSample(t, h, "", path, "mitigated")
	second := exceptionResponse(t, post(exceptionSample(t, h, "", path, "revoked")))
	if second.Active || second.Reason != "authority_revoked" || second.Version != 2 || second.History[1].State != "active" ||
		!reflect.DeepEqual(first.Incidents, second.Incidents) || post(stale).Code != 409 {
		t.Fatal("stale exception concealed revocation or rewrote history")
	}
	// An unrelated report leaves the binding intact. New evidence about
	// this particular case invalidates it without erasing its history.
	third := exceptionResponse(t, post(exceptionSample(t, h, "", path, "mitigated")))
	if request(h, "POST", "/api/reports", files[2]).Code != 200 || !exceptionResponse(t, request(h, "GET", path)).Active {
		t.Fatal("unrelated case invalidated the exception")
	}
	if request(h, "POST", "/api/reports", files[3]).Code != 200 {
		t.Fatal("repair")
	}
	after := exceptionResponse(t, request(h, "GET", path))
	if after.Active || after.Eligible || !after.ReviewDue || after.Reason != "case_changed" || !reflect.DeepEqual(after.Incidents, third.Incidents) ||
		!s.read().byID[id].Lifecycle.CloseRecommended {
		t.Fatal("a successful control review lost incident follow-up")
	}
	if request(h, "POST", "/api/reports", files[4]).Code != 200 {
		t.Fatal("recurrence")
	}
	after = exceptionResponse(t, request(h, "GET", path))
	if after.Round != 2 || !after.Eligible || after.Active || after.Reason != "case_changed" || !reflect.DeepEqual(first.Incidents, after.Incidents) {
		t.Fatal("exception leaked into another round")
	}
	renew := exceptionSample(t, h, "", path, "accepted")
	before := s.read()
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if post(renew).Code == 200 || s.read().sequence != before.sequence || !reflect.DeepEqual(before.exceptions, s.read().exceptions) {
		t.Fatal("failed commit published an exception")
	}
	restored, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.close()
	h = restored.handler(localHost)
	recovered := exceptionResponse(t, request(h, "GET", path))
	recovered.At = after.At
	if !reflect.DeepEqual(recovered, after) || !reflect.DeepEqual(restored.read().Cases, before.Cases) || restored.read().head != before.head {
		t.Fatal("durable history did not survive a newer case revision")
	}
	renewed := exceptionResponse(t, post(renew))
	if !renewed.Active || renewed.Round != 2 || renewed.Version != 4 || !reflect.DeepEqual(renewed.Incidents, first.Incidents) {
		t.Fatal("new review removed the incident or inherited obsolete evidence")
	}
}

func TestExceptionHandoffAndAuthorization(t *testing.T) {
	dir := t.TempDir()
	p, tokens := makePolicy(t)
	s, err := newSession(dir, p)
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	send := func(role, method, uri, body string) *httptest.ResponseRecorder {
		return protectedRequest(h, tokens[role], method, uri, body)
	}
	if send("operator", "POST", "/api/sample", "").Code != 200 {
		t.Fatal("sample")
	}
	id := subjectID(t, s, "support-mcp")
	base := "/api/cases/" + id
	path := base + "/exception"
	raw := exceptionSample(t, h, tokens["operator"], path, "accepted")
	start := s.read()
	for _, role := range []string{"viewer", "reviewer"} {
		if send(role, "GET", path, "").Code != 200 || send(role, "GET", path+"/example/accepted", "").Code != 403 ||
			send(role, "POST", path, raw).Code != 403 || send(role, "GET", "/api/exceptions", "").Code != 200 {
			t.Fatal("unexpected exception access")
		}
	}
	if send("operator", "POST", "/api/cases/"+subjectID(t, s, "agent-admin")+"/exception", raw).Code != 409 ||
		s.read().head != start.head {
		t.Fatal("wrong case accepted")
	}
	first := exceptionResponse(t, send("operator", "POST", path, raw))
	if !first.Active {
		t.Fatal(first.Reason)
	}
	assign, _ := json.Marshal(assignmentCommand{Action: "assign", Assignee: "local-operator", Due: time.Now().Add(time.Hour), Reference: "OPS-1"})
	if send("admin", "POST", base+"/handoff", string(assign)).Code != 200 {
		t.Fatal("handoff")
	}
	current := exceptionResponse(t, send("viewer", "GET", path, ""))
	if current.Active || current.Eligible || current.AssigneeRef != "local-operator" || current.Acknowledged ||
		send("operator", "POST", path, raw).Code != 409 {
		t.Fatal("unsigned handoff kept the exception active")
	}
	if send("operator", "POST", base+"/handoff", `{"action":"acknowledge","version":1,"reference":"OPS-2"}`).Code != 200 {
		t.Fatal("acknowledge")
	}
	fresh := exceptionSample(t, h, tokens["operator"], path, "mitigated")
	if updated := exceptionResponse(t, send("operator", "POST", path, fresh)); !updated.Active || !updated.Acknowledged || updated.AssignmentVersion != 2 {
		t.Fatal("new binding did not use acknowledged handoff")
	}
	pending := exceptionSample(t, h, tokens["operator"], path, "expired")
	before := s.read()
	original := leasePolicy(t, p)
	admin := leasedActor(t, s, tokens["admin"])
	prior, _ := before.exceptions[id].Last()
	staged := logChange(admin, "exception", id, prior.Input.Request.Kind)
	staged.Exception = &exceptionRecord{ReportCount: len(before.Artifacts), Record: prior}
	if prior.Input.Subject.AssigneeRevision == "" || !s.canPublish(staged) {
		t.Fatal("missing live assignee generation at commit")
	}
	for _, role := range []string{"viewer", "reviewer"} {
		restricted := logChange(leasedActor(t, s, tokens[role]), "exception", id, staged.Target)
		restricted.Exception = staged.Exception
		if s.canPublish(restricted) {
			t.Fatal("non-operator passed exception publication check")
		}
	}
	persisted, err := json.Marshal(staged)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range original.Users {
		if bytes.Contains(persisted, []byte(u.Digest)) || bytes.Contains(persisted, []byte(tokens[u.Role])) {
			t.Fatal("credential material in journal")
		}
	}
	changeDuringUpload(t, h, tokens["operator"], path, []byte(pending), nil, func() {
		policy := leasePolicy(t, p)
		policy.Users[1].Revoked = true
		writeLeasePolicy(t, p, policy)
	})
	if s.read().head != before.head || s.read().exceptions[id].Version() != 2 || s.canPublish(staged) || !s.access.current(admin) {
		t.Fatal("revoked upload changed state")
	}
	if send("admin", "POST", path, pending).Code != 409 || send("admin", "GET", path+"/example/accepted", "").Code != 409 {
		t.Fatal("administrator bypassed departed assignee")
	}
	current = exceptionResponse(t, send("viewer", "GET", path, ""))
	if current.Eligible || current.Active || !current.ReviewDue || !reflect.DeepEqual(current.Incidents, first.Incidents) {
		t.Fatal("departed assignee retained exception")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := newSession(dir, p)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.close()
	h = reopened.handler(localHost)
	var rows []exceptions.Report
	res := send("viewer", "GET", "/api/exceptions", "")
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &rows) != nil || len(rows) != 1 || rows[0].Active ||
		!reflect.DeepEqual(rows[0].Incidents, first.Incidents) || rows[0].Version != 2 {
		t.Fatal("queue lost the pending review after restart")
	}
	for _, token := range tokens {
		if bytes.Contains(res.Body.Bytes(), []byte(token)) {
			t.Fatal("credential in exception queue")
		}
	}
	// Restoring exactly the same name, role, token and expiry is still a
	// new policy generation. Exercise rotation separately from departure.
	for i := range 2 {
		if i == 1 {
			original.Users[1].Digest = evidence.HashBytes([]byte("replacement for the same operator"))
		}
		writeLeasePolicy(t, p, original)
		stamp := time.Date(2026, 10, 1, 12, i, 0, 0, time.UTC)
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		current = exceptionResponse(t, send("viewer", "GET", path, ""))
		if !current.ReviewDue || current.Active || current.Reason != "identity_changed" || !current.Eligible ||
			current.AssigneeRevision == prior.Input.Subject.AssigneeRevision || reopened.canPublish(staged) ||
			send("admin", "POST", path, pending).Code != 409 {
			t.Fatal("policy rewrite silently revived an earlier approval")
		}
		fresh = exceptionSample(t, h, tokens["admin"], path, "mitigated")
		renewed := exceptionResponse(t, send("admin", "POST", path, fresh))
		if !renewed.Active || !reflect.DeepEqual(renewed.Incidents, first.Incidents) {
			t.Fatal("fresh independent evidence did not preserve the incident")
		}
		pending = exceptionSample(t, h, tokens["admin"], path, "expired")
		prior, _ = reopened.read().exceptions[id].Last()
		staged.Exception.Record = prior
		if !reopened.canPublish(staged) {
			t.Fatal("current assignment refused")
		}
	}
}

func TestExceptionQueueUsesFrozenDeadlines(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if request(h, "POST", "/api/reports", testSamples(t)[1]).Code != 200 {
		t.Fatal("baseline")
	}
	var active exceptions.Report
	for _, tc := range [][2]string{{"support-mcp", "accepted"}, {"agent-admin", "failed-control"}} {
		name, scenario := tc[0], tc[1]
		path := "/api/cases/" + subjectID(t, s, name) + "/exception"
		raw := exceptionSample(t, h, "", path, scenario)
		r := exceptionResponse(t, protectedRequest(h, "", "POST", path, raw))
		if scenario == "accepted" {
			active = r
		}
	}
	w := s.read()
	before, err := s.exceptionsAt(w, active.ReviewAt.Add(-time.Nanosecond))
	if err != nil || len(before) != 2 || before[0].Reason != "control_failed" || before[1].CaseID != active.CaseID || !before[1].Active {
		t.Fatalf("review queue order %v", err)
	}
	at, err := s.exceptionsAt(w, active.ReviewAt)
	if err != nil || len(at) != 2 || s.read().head != w.head {
		t.Fatal("deadline check mutated the workspace")
	}
	for _, r := range at {
		if !r.ReviewDue || r.Active || len(r.Incidents) != 1 || r.Incidents[0].State != "open" {
			t.Fatal("deadline failed to restore review")
		}
		if r.CaseID == active.CaseID && (r.Reason != "control_expired" || r.History[0].State != "active") {
			t.Fatal("original decision erased on expiry")
		}
	}
}

func TestExceptionConcurrentUploadAndReplay(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if request(h, "POST", "/api/sample").Code != 200 {
		t.Fatal("sample")
	}
	id := subjectID(t, s, "support-mcp")
	path := "/api/cases/" + id + "/exception"
	raw := exceptionSample(t, h, "", path, "accepted")
	other := exceptionSample(t, h, "", path, "expired")
	results := make(chan int, 2)
	var wg sync.WaitGroup
	for _, body := range []string{raw, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- protectedRequest(h, "", "POST", path, body).Code
		}()
	}
	wg.Wait()
	close(results)
	counts := map[int]int{}
	for code := range results {
		counts[code]++
	}
	w := s.read()
	if counts[200] != 1 || counts[409] != 1 || w.exceptions[id].Version() != 1 || w.sequence != 2 || w.audit[1].Action != "exception" {
		t.Fatal("concurrent replacements were not serialized")
	}
	rec, _ := w.exceptions[id].Last()
	original := change{activity: w.audit[1], Exception: &exceptionRecord{ReportCount: len(w.Artifacts), Record: rec}}
	w.exceptions = nil
	for _, alter := range []func(*change){
		func(c *change) { c.Role = "viewer" },
		func(c *change) { c.Target = "close" },
		func(c *change) { c.Exception.ReportCount = 0 },
		func(c *change) { c.Exception.Record.Digest = "invalid" },
		func(c *change) { c.Exception.Record.Input.Subject.Round++ },
		func(c *change) { c.CaseID = "missing" },
	} {
		bad := original
		x := *bad.Exception
		bad.Exception = &x
		alter(&bad)
		if w.restoreException(bad) == nil || len(w.exceptions) > 0 {
			t.Fatal("invalid historical entry published")
		}
	}
	if w.restoreException(original) != nil || w.restoreException(original) == nil || w.exceptions[id].Version() != 1 {
		t.Fatal("valid journal restore or duplicate detection failed")
	}
}
