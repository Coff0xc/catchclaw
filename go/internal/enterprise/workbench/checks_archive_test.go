package workbench

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
)

func archivedChecks(t *testing.T, h http.Handler, token string) checkView {
	t.Helper()
	r := protectedRequest(h, token, "GET", "/api/checks", "")
	var v checkView
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &v) != nil || strings.Contains(r.Body.String(), `"export":`) ||
		strings.Contains(r.Body.String(), `"reports":`) || strings.Contains(r.Body.String(), "external-unobserved-mcp-recovered") {
		t.Fatalf("invalid or excessive historical projection HTTP %d", r.Code)
	}
	return v
}

func TestChecksArchiveScheduleUploadAndRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	t0 := time.Now().UTC().Add(-6 * time.Minute)
	if err := s.advance(&dispatch.Command{Action: "enable"}, t0, principal{Name: "local", Role: "admin"}, "1"); err != nil {
		t.Fatal(err)
	}
	first := protectedRequest(h, "", "GET", "/api/checks/example", "")
	if first.Code != 200 {
		t.Fatal("missing R1 request")
	}
	s.pulse(t0.Add(5 * time.Minute))
	r2 := archivedChecks(t, h, "")
	if len(r2.PastChecks) != 1 || r2.Round != 2 {
		t.Fatal("no pending R1 check")
	}
	id := r2.PastChecks[0].Task.ID
	if r2.ArchiveStatus[id] != "waiting" {
		t.Fatal("R1 shown as received")
	}
	query := "?archive_task=" + url.QueryEscape(id)
	path := "/api/checks" + query + "&archive_round=1"
	body := first.Body.String()
	current := protectedRequest(h, "", "GET", "/api/checks/example", "")
	example := protectedRequest(h, "", "GET", "/api/checks/example"+query, "")
	if current.Code != 200 || example.Code != 200 || current.Body.String() == body {
		t.Fatal("current and prior samples confused")
	}
	previous := s.read()
	for _, bad := range []struct {
		path, body string
		code       int
	}{
		{"/api/checks/receipt", body, 409},
		{"/api/checks/receipt", example.Body.String(), 400},
		{"/api/checks/receipt" + query + "&archive_round=1", body, 400},
		{path, current.Body.String(), 400},
		{path, example.Body.String(), 400},
		{path, `{"action":"manual"}`, 400},
		{path, strings.Replace(body, `"action":`, `"action":"receipt","action":`, 1), 400},
		{path + "&archive_round=1", body, 400},
		{path + "&archive_task=other", body, 400},
		{path + "&other=1", body, 400},
		{"/api/checks" + query, body, 400},
		{"/api/checks" + query + "&archive_round=2", body, 409},
	} {
		if r := postedCheck(h, "", bad.path, bad.body); r.Code != bad.code {
			t.Fatalf("%s: want %d got %d %.100s", bad.path, bad.code, r.Code, r.Body.String())
		}
	}
	for _, q := range []string{"?archive_task=unknown", "?archive_task=", query + "&archive_task=other"} {
		if r := protectedRequest(h, "", "GET", "/api/checks/example"+q, ""); r.Code != 404 {
			t.Fatal("invalid reference fell back to R2")
		}
	}
	if !reflect.DeepEqual(archivedChecks(t, h, ""), r2) || s.read().sequence != previous.sequence {
		t.Fatal("rejected upload changed history")
	}
	s.checkError = true
	for i := 0; i < 2; i++ {
		if r := postedCheck(h, "", path, body); r.Code != 200 {
			t.Fatalf("file %d: %d %s", i, r.Code, r.Body.String())
		}
	}
	v := archivedChecks(t, h, "")
	got := s.read()
	rec := v.PastChecks[0].Receipt
	if rec == nil || v.ArchiveStatus[id] != "received" || rec.LagMS < 360000 || !rec.ReceivedAt.Before(t0.Add(15*time.Minute)) ||
		!v.ScheduleError || v.Round != 2 || !reflect.DeepEqual(v.Tasks, r2.Tasks) || !reflect.DeepEqual(v.Leads, r2.Leads) ||
		!reflect.DeepEqual(v.Links, r2.Links) || v.Coverage != r2.Coverage || v.Coverage.Verified != 4 ||
		got.sequence != previous.sequence+1 || !reflect.DeepEqual(previous.Workspace, got.Workspace) ||
		!reflect.DeepEqual(previous.inbox, got.inbox) || !reflect.DeepEqual(previous.assignments, got.assignments) ||
		!reflect.DeepEqual(previous.history, got.history) || len(v.Events) != len(r2.Events)+1 {
		t.Fatal("R1 receipt modified R2, its assigned owners, cases, delivery or scheduler health")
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
	if r := postedCheck(h, "", path, body); r.Code != 200 || s.read().sequence != got.sequence {
		t.Fatal("retry after restart added work")
	}
	reopened := archivedChecks(t, h, "")
	if !reflect.DeepEqual(reopened.Snapshot, v.Snapshot) || reopened.ArchiveStatus[id] != "received" {
		t.Fatal("receipt lost on restart")
	}
	if r := postedCheck(h, "", "/api/checks/receipt", current.Body.String()); r.Code != 200 || s.viewChecks().Coverage.Verified != 5 ||
		len(s.read().Artifacts) != len(previous.Artifacts)+1 || s.read().sequence != got.sequence+1 {
		t.Fatal("independent current receipt route no longer works")
	}
}

func TestChecksArchiveProtectedDisplayAndSnapshotRollback(t *testing.T) {
	f := recoveryWorkspace(t)
	s, err := newSession(f.source, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	token := f.tokens["operator"]
	if r := postedCheck(h, token, "/api/checks", `{"action":"manual"}`); r.Code != 200 {
		t.Fatalf("R2 status %d", r.Code)
	}
	initial := archivedChecks(t, h, f.tokens["viewer"])
	if len(initial.PastChecks) != 1 {
		t.Fatal("viewer missing pending request")
	}
	id := initial.PastChecks[0].Task.ID
	example := "/api/checks/example?archive_task=" + url.QueryEscape(id)
	r := protectedRequest(h, token, "GET", example, "")
	if r.Code != 200 {
		t.Fatal("historical sample unavailable")
	}
	body := r.Body.String()
	original := s.read()
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	before := filepath.Join(f.root, "before")
	b1 := mustRecover(t, f.args("backup", f.source, before, ""))
	s, err = newSession(f.source, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	h = s.handler(localHost)
	for _, role := range []string{"viewer", "reviewer"} {
		who := f.tokens[role]
		if protectedRequest(h, who, "GET", example, "").Code != 403 || postedCheck(h, who, "/api/checks", body).Code != 403 ||
			postedCheck(h, who, "/api/checks?archive_task="+url.QueryEscape(id)+"&archive_round=1", body).Code != 403 {
			t.Fatalf("%s obtained source material or wrote history", role)
		}
	}
	if protectedRequest(h, "", "GET", "/api/checks", "").Code != 401 || postedCheck(h, "", "/api/checks", body).Code != 401 ||
		s.read().sequence != original.sequence {
		t.Fatal("anonymous access or denied request affected dispatch")
	}
	delivery := original.Handler(localHost)
	if protectedRequest(delivery, "", "GET", "/api/checks", "").Code != 404 || protectedRequest(delivery, "", "GET", example, "").Code != 404 ||
		postedCheck(delivery, "", "/api/checks", body).Code != 404 {
		t.Fatal("read-only delivery mounted interactive checks")
	}
	if r := postedCheck(h, token, "/api/checks", body); r.Code != 200 {
		t.Fatalf("archive response %d %.150s", r.Code, r.Body.String())
	}
	current := archivedChecks(t, h, f.tokens["viewer"])
	if current.ArchiveStatus[id] != "received" || current.PastChecks[0].Receipt == nil ||
		!reflect.DeepEqual(current.Tasks, initial.Tasks) || current.Coverage != initial.Coverage ||
		!reflect.DeepEqual(s.read().Workspace, original.Workspace) || s.read().sequence != original.sequence+1 {
		t.Fatal("receipt changed cases or protected display")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	after := filepath.Join(f.root, "after")
	b2 := mustRecover(t, f.args("backup", f.source, after, ""))
	if b1.Digest == b2.Digest || b2.Sequence != b1.Sequence+1 || b2.DispatchEvents != b1.DispatchEvents+1 ||
		b1.Cases != b2.Cases || b1.Originals != b2.Originals {
		t.Fatal("expected a single dispatch and audit entry")
	}
	for _, prior := range []struct {
		dir, digest string
		view        checkView
	}{{before, b1.Digest, initial}, {after, b2.Digest, current}} {
		target := prior.dir + "-restored"
		mustRecover(t, f.args("restore", prior.dir, target, prior.digest))
		restored, err := newSession(target, f.policy)
		if err != nil {
			t.Fatal(err)
		}
		v := archivedChecks(t, restored.handler(localHost), f.tokens["reviewer"])
		if err := restored.close(); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(prior.view, v) {
			t.Fatal("restore crossed delivery boundaries or changed current cases")
		}
	}
}
