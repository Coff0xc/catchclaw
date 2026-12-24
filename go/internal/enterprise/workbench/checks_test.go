package workbench

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	bolt "go.etcd.io/bbolt"
)

func postedCheck(h http.Handler, token, path, body string) *httptest.ResponseRecorder {
	view := protectedRequest(h, token, "GET", "/api/checks", "")
	var v checkView
	if view.Code == 200 {
		_ = json.Unmarshal(view.Body.Bytes(), &v)
	}
	req := httptest.NewRequest("POST", "http://"+localHost+path, strings.NewReader(body))
	req.Header.Set("Origin", "http://"+localHost)
	req.Header.Set("X-CatchClaw-Session", "synthetic")
	req.Header.Set("X-CatchClaw-Grant", strconv.FormatUint(v.Grant, 10))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	return res
}

func checkCommand(t *testing.T, h http.Handler, body string) checkView {
	t.Helper()
	res := postedCheck(h, "", "/api/checks", body)
	var state checkView
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &state) != nil {
		t.Fatalf("check action %s: %d %.256s", body, res.Code, res.Body.String())
	}
	if len(state.Reports) > 0 || strings.Contains(res.Body.String(), `"reports":`) {
		t.Fatal("embedded originals exposed")
	}
	return state
}

func TestChecksJoinWorkspaceAcrossReboot(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	initial := s.viewChecks()
	if initial.Enabled || len(initial.Preview.Targets) != 5 || initial.Coverage.Total != 0 {
		t.Fatal("preview started work")
	}
	event := `{"action":"change","request_id":"event-7"}`
	first := checkCommand(t, h, event)
	if first.Round != 1 || first.Coverage.Total != 5 || first.Coverage.Verified != 4 || first.Coverage.Confirmed != 2 || first.Coverage.Expected != 2 || first.Coverage.Pending != 1 || first.Coverage.Unclaimed != 1 || len(first.Links) != 5 {
		t.Fatalf("bad discovery %+v %d links", first.Coverage, len(first.Links))
	}
	id := subjectID(t, s, "support-mcp")
	if n := checkCommand(t, h, event); n.Round != 1 || s.read().sequence != 1 {
		t.Fatal("duplicate delivery")
	}
	repair := checkCommand(t, h, `{"action":"repair"}`)
	if len(repair.Links) != 5 || !s.read().byID[id].Lifecycle.CloseRecommended {
		t.Fatal("expected independent repair")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h = s.handler(localHost)
	if n := checkCommand(t, h, event); n.Round != 2 || s.read().sequence != 2 {
		t.Fatal("idempotency lost at restart")
	}
	last := checkCommand(t, h, `{"action":"follow"}`)
	view := s.read()
	if last.Coverage.Verified != 3 || last.Coverage.Pending != 2 || last.Coverage.Confirmed != 1 || len(view.Artifacts) != 5 ||
		view.byID[id].Decision != "reopened" || view.byID[id].Lifecycle.Round != 2 || view.byID[subjectID(t, s, "agent-admin")].Lifecycle.CloseRecommended {
		t.Fatalf("incorrect follow-up %+v", last.Coverage)
	}
	checkCommand(t, h, `{"action":"follow"}`)
	if len(s.read().Artifacts) != 5 || s.read().sequence != 3 {
		t.Fatal("repeated follow-up produced work")
	}
	claimed := checkCommand(t, h, fmt.Sprintf(`{"action":"claim","lead_id":%q}`, last.Leads[0].ID))
	if claimed.Coverage.Total != 6 || claimed.Coverage.Unclaimed != 0 || len(claimed.Links) != 6 {
		t.Fatalf("claim did not enter next coverage %+v", claimed.Coverage)
	}
}

func TestSharedTransactionRollsBackQueueOnWorkspaceRejection(t *testing.T) {
	for _, dir := range []string{"", t.TempDir()} {
		s, err := newSession(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		original := s.current
		s.current.Artifacts = map[string]Artifact{}
		for i := 1; i <= maxReports; i++ {
			s.current.Artifacts["r"+strconv.Itoa(i)] = Artifact{}
		}
		h := s.handler(localHost)
		body := `{"action":"manual","request_id":"request-1"}`
		if res := postedCheck(h, "", "/api/checks", body); res.Code != 409 {
			t.Fatal("expected report limit")
		}
		if v, err := s.checks.View(); err != nil || v.Round != 0 || s.current.sequence != 0 || len(v.Events) != 0 {
			t.Fatal("queue or journal committed without report")
		}
		s.current = original
		if dir != "" {
			if err := s.close(); err != nil {
				t.Fatal(err)
			}
			s, err = newSession(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			h = s.handler(localHost)
		}
		if v := checkCommand(t, h, body); v.Round != 1 || len(s.read().Artifacts) != 1 {
			t.Fatal("rollback consumed request ID")
		}
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPeriodicChecksWithoutBrowserAndRevocation(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	p := principal{Name: "local", Role: "admin"}
	cmd := dispatch.Command{Action: "enable", IntervalSeconds: 60}
	now := time.Now().UTC().Add(-61 * time.Second)
	if err := s.advance(&cmd, now, p, "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	finish := s.schedule(context.Background())
	deadline := time.Now().Add(5 * time.Second)
	for s.viewChecks().Round < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	finish()
	v := s.viewChecks()
	if v.Round != 2 || v.ScheduleError || len(s.read().Artifacts) != 1 || s.read().sequence != 2 {
		t.Fatal("background restart did not catch up exactly once")
	}
	for _, task := range v.Tasks {
		if task.Status == "assigned" {
			if err := s.advance(&dispatch.Command{Action: "reassign", TaskID: task.ID, Reason: "handover"}, time.Now().UTC(), p, "1"); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	s.pulse(time.Now().UTC().Add(6 * time.Minute))
	if s.viewChecks().Coverage.Overdue == 0 {
		t.Fatal("deadlines postponed")
	}
	h := s.handler(localHost)
	paused := checkCommand(t, h, `{"action":"pause"}`)
	s.pulse(time.Now().UTC().Add(30 * time.Minute))
	if s.viewChecks().Round != paused.Round {
		t.Fatal("pause did not stop timer")
	}
	revoked := checkCommand(t, h, `{"action":"revoke"}`)
	if revoked.Authorized || revoked.Enabled || len(revoked.Tasks) > 0 || len(revoked.Links) > 0 {
		t.Fatal("revoked queue visible")
	}
	if res := postedCheck(h, "", "/api/checks", `{"action":"manual"}`); res.Code != 409 {
		t.Fatal("revoked check ran")
	}
	restored := checkCommand(t, h, `{"action":"resume"}`)
	if restored.Enabled || !restored.Authorized || restored.Grant == v.Grant {
		t.Fatal("incorrect grant renewal")
	}
	if s.advance(&cmd, time.Now().UTC(), p, "1") == nil {
		t.Fatal("stale grant accepted")
	}
}

func TestScheduledSourceRecoveryAndRoleGuards(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	act := func(role, action string) int {
		return postedCheck(h, tokens[role], "/api/checks", action).Code
	}
	if act("viewer", `{"action":"manual"}`) != 403 || act("reviewer", `{"action":"enable"}`) != 403 || act("operator", `{"action":"resume"}`) != 403 || act("operator", `{"action":"enable","interval_seconds":60}`) != 200 {
		t.Fatal("invalid role grants")
	}
	v := s.viewChecks()
	example := protectedRequest(h, tokens["operator"], "GET", "/api/checks/example", "")
	if example.Code != 200 || protectedRequest(h, tokens["viewer"], "GET", "/api/checks/example", "").Code != 403 {
		t.Fatal("example access")
	}
	if protectedRequest(h, tokens["operator"], "POST", "/api/checks/receipt", `{"action":"revoke"}`).Code != 400 {
		t.Fatal("a receipt could execute a control action")
	}
	raw, err := os.ReadFile("../dispatch/testdata/recovered.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range v.Tasks {
		if task.Subject != "unobserved-mcp" {
			continue
		}
		in := dispatch.Command{Action: "receipt", Receipt: &dispatch.Receipt{Grant: v.Grant, Revision: task.Revision, TaskID: task.ID, AuthorityRef: "external-assurance", KnownAt: task.At.Add(time.Minute), Export: raw}}
		b, _ := json.Marshal(in)
		if code := postedCheck(h, tokens["operator"], "/api/checks/receipt", string(b)).Code; code != 200 {
			t.Fatal("late evidence rejected", code)
		}
	}
	if s.viewChecks().Coverage.Verified != 5 || len(s.read().Artifacts) != 2 {
		t.Fatal("receipt did not reconcile")
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	s.pulse(v.NextAt)
	if !s.viewChecks().ScheduleError || s.viewChecks().Round != v.Round {
		t.Fatal("missing authorization allowed a scheduled round")
	}
	other := s.access.scope
	other.Region = "another-region"
	file := path + ".new"
	if err := initializeAccess(file, other, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	outsider, err := newSession("", file)
	if err != nil {
		t.Fatal(err)
	}
	if outsider.checks != nil {
		t.Fatal("wrong scope mounted sample driver")
	}
}

func TestRepeatedExternalLeadDoesNotChangeStoredSnapshot(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	checkCommand(t, h, `{"action":"manual"}`)
	var fixture struct {
		Observation json.RawMessage `json:"observation"`
	}
	raw, err := os.ReadFile("../dispatch/lead.json")
	if err != nil || json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("invalid synthetic observation")
	}
	data, _ := json.Marshal(dispatch.Command{Action: "observe", RequestID: "repeated-lead", Observation: &dispatch.Observation{
		Grant: 1, AuthorityRef: "external-assurance", Export: fixture.Observation,
	}})
	v := checkCommand(t, h, string(data))
	if len(v.Leads) != 1 || s.read().sequence != 1 {
		t.Fatal("repeated external lead created work")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h = s.handler(localHost)
	if v := checkCommand(t, h, string(data)); len(v.Leads) != 1 || s.read().sequence != 1 {
		t.Fatal("replay after recovery")
	}
	if postedCheck(h, "", "/api/checks", `{"action":"manual","request_id":"repeated-lead"}`).Code != 409 {
		t.Fatal("idempotency key lost")
	}
}

func TestDispatchLostJournalEntryBlocksRecovery(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	checkCommand(t, s.handler(localHost), `{"action":"manual"}`)
	if err := s.db.Update(func(tx *bolt.Tx) error {
		j := tx.Bucket([]byte("dispatch/events/v1"))
		key, _ := j.Cursor().First()
		return j.Delete(key)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if stale, err := newSession(dir, ""); err == nil {
		_ = stale.close()
		t.Fatal("truncated history accepted")
	}
}

func TestDispatchHistoryCannotRestoreAsFreshGrant(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	if protectedRequest(h, "", "POST", "/api/checks", `{"action":"manual"}`).Code != 409 {
		t.Fatal("missing source grant")
	}
	checkCommand(t, h, `{"action":"manual"}`)
	checkCommand(t, h, `{"action":"revoke"}`)
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if s.viewChecks().Authorized {
		t.Fatal("lost revocation")
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		for _, bucket := range []string{"dispatch/v1", "dispatch/requests/v1", "dispatch/events/v1"} {
			if err := tx.DeleteBucket([]byte(bucket)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if stale, err := newSession(dir, ""); err == nil {
		_ = stale.close()
		t.Fatal("missing queue became a fresh authorization")
	}
}
