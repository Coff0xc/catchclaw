package workbench

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
)

const currentExamplePath = "/api/checks/example"

func selectedExample(id string) string {
	return currentExamplePath + "?current_task=" + url.QueryEscape(id)
}

func TestChecksCurrentReceiptCutoffAndRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	h := s.handler(localHost)
	issued := time.Now().UTC().Add(-16 * time.Minute)
	if err := s.advance(&dispatch.Command{Action: "change"}, issued, principal{Name: "local", Role: "admin"}, "1"); err != nil {
		t.Fatal(err)
	}
	s.pulse(issued.Add(5 * time.Minute))
	expired := archivedChecks(t, h, "")
	if expired.CurrentReceipt == nil || expired.CurrentReceipt.Status != "expired" || expired.CurrentReceipt.Reason != "receipt_cutoff" ||
		expired.Coverage.Verified != 4 || expired.Coverage.Pending != 1 {
		t.Fatal("an outstanding check did not expire independently of the on-call transfer")
	}
	id := expired.CurrentReceipt.TaskID
	cmd, ok := dispatch.CurrentExample(expired.Snapshot, id, issued.Add(5*time.Minute))
	if !ok {
		t.Fatal("the original request was already unavailable at handoff")
	}
	stale, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	rejected := func() {
		t.Helper()
		before := s.read()
		for _, path := range []string{currentExamplePath, selectedExample(id)} {
			if res := protectedRequest(h, "", "GET", path, ""); res.Code != http.StatusNotFound {
				t.Fatal("expired task offered a receipt", res.Code)
			}
		}
		for _, path := range []string{"/api/checks", "/api/checks/receipt"} {
			if res := postedCheck(h, "", path, string(stale)); res.Code != http.StatusConflict {
				t.Fatal("expired receipt submitted", res.Code)
			}
		}
		if !reflect.DeepEqual(expired, archivedChecks(t, h, "")) || s.read().sequence != before.sequence {
			t.Fatal("rejected requests changed the queue or journal")
		}
	}
	rejected()
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h = s.handler(localHost)
	rejected()
	fresh := checkCommand(t, h, `{"action":"manual"}`)
	if fresh.Round != expired.Round+1 || len(fresh.PastChecks) != 1 || fresh.PastChecks[0].Task.ID != id ||
		fresh.ArchiveStatus[id] != "expired" || fresh.CurrentReceipt == nil || fresh.CurrentReceipt.Status != "waiting" ||
		fresh.CurrentReceipt.TaskID == id || fresh.Coverage.Verified != 4 {
		t.Fatal("new request inherited the previous receipt or lost the original")
	}
	if protectedRequest(h, "", "GET", selectedExample(id), "").Code != 404 ||
		postedCheck(h, "", "/api/checks/receipt", string(stale)).Code != 409 {
		t.Fatal("previous request was silently redirected")
	}
	sample := protectedRequest(h, "", "GET", selectedExample(fresh.CurrentReceipt.TaskID), "")
	legacy := protectedRequest(h, "", "GET", currentExamplePath, "")
	if sample.Code != 200 || legacy.Code != 200 || sample.Body.String() != legacy.Body.String() {
		t.Fatal("legacy and selected requests should agree")
	}
	received := checkCommand(t, h, sample.Body.String())
	if received.CurrentReceipt == nil || received.CurrentReceipt.Status != "received" || received.Coverage.Verified != 5 ||
		!reflect.DeepEqual(fresh.PastChecks, received.PastChecks) {
		t.Fatal("new receipt did not resolve only the current task")
	}
	sequence := s.read().sequence
	if repeat := checkCommand(t, h, legacy.Body.String()); !reflect.DeepEqual(received, repeat) || s.read().sequence != sequence ||
		protectedRequest(h, "", "GET", currentExamplePath, "").Code != 404 {
		t.Fatal("duplicate receipt changed history or offered another sample")
	}
}

func TestChecksCurrentReceiptScopeAndRole(t *testing.T) {
	policy, tokens := makePolicy(t)
	s, err := newSession("", policy)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	operator := tokens["operator"]
	if postedCheck(h, operator, "/api/checks", `{"action":"manual"}`).Code != 200 {
		t.Fatal("start")
	}
	v := archivedChecks(t, h, tokens["viewer"])
	if v.CurrentReceipt == nil || v.CurrentReceipt.Status != "waiting" {
		t.Fatal("viewer missing the server cutoff status")
	}
	path := selectedExample(v.CurrentReceipt.TaskID)
	r := protectedRequest(h, operator, "GET", path, "")
	if r.Code != 200 {
		t.Fatal("missing selected example")
	}
	for _, role := range []string{"viewer", "reviewer"} {
		if protectedRequest(h, tokens[role], "GET", path, "").Code != 403 ||
			postedCheck(h, tokens[role], "/api/checks/receipt", r.Body.String()).Code != 403 {
			t.Fatalf("%s obtained or submitted the example", role)
		}
	}
	for _, bad := range []string{selectedExample(""), selectedExample("unknown"), path + "&current_task=x",
		path + "&archive_task=x", path + "&gateway_task=x", path + "&sample=aligned"} {
		if protectedRequest(h, operator, "GET", bad, "").Code != 404 {
			t.Fatalf("malformed selection substituted a valid request: %s", bad)
		}
	}
	if postedCheck(h, operator, "/api/checks", `{"action":"revoke","reason":"test-withdrawal"}`).Code != 200 {
		t.Fatal("revoke")
	}
	revoked := archivedChecks(t, h, operator)
	if revoked.Authorized || revoked.CurrentReceipt != nil || len(revoked.Tasks) != 0 ||
		protectedRequest(h, operator, "GET", path, "").Code != 404 || protectedRequest(h, operator, "GET", currentExamplePath, "").Code != 404 ||
		postedCheck(h, operator, "/api/checks/receipt", r.Body.String()).Code != 409 {
		t.Fatal("withdrawn task available")
	}
	if postedCheck(h, tokens["admin"], "/api/checks", `{"action":"resume"}`).Code != 200 {
		t.Fatal("resume")
	}
	renewed := archivedChecks(t, h, operator)
	if renewed.CurrentReceipt == nil || renewed.CurrentReceipt.Status != "waiting" || renewed.CurrentReceipt.TaskID == v.CurrentReceipt.TaskID ||
		protectedRequest(h, operator, "GET", path, "").Code != 404 || postedCheck(h, operator, "/api/checks/receipt", r.Body.String()).Code != 409 {
		t.Fatal("renewal reused a revoked request")
	}
}
