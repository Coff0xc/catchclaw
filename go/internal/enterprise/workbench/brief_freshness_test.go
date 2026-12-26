package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func readCopyBrief(t *testing.T, h http.Handler, token, id string, status int, modes ...string) copyableBrief {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://"+localHost+"/api/cases/"+id+"/brief", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for _, mode := range modes {
		req.Header.Add(briefReadHeader, mode)
	}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	if res.Code != status {
		t.Fatalf("read %v: want %d got %d", modes, status, res.Code)
	}
	var b copyableBrief
	if status != http.StatusOK {
		if strings.Contains(res.Body.String(), id) {
			t.Fatal("denied response disclosed a summary")
		}
		return b
	}
	if err := json.Unmarshal(res.Body.Bytes(), &b); err != nil || b.CaseID != id || b.Round < 1 || b.Decision == "" || !auditHash(b.Content) ||
		!strings.HasPrefix(b.Content, "sha256:") || len(b.Content) != 71 || b.ZH == "" || b.EN == "" || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("incomplete checked brief for %v %v %+v", modes, err, b)
	}
	return b
}

func TestBriefCopyFollowsOneCase(t *testing.T) {
	s, err := newSession(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if res := request(h, "POST", "/api/advisories/sample/upgrade"); res.Code != 200 {
		t.Fatal(res.Body)
	}
	id := subjectID(t, s, "mcp-live")
	first := readCopyBrief(t, h, "", id, 200, "open")
	if first.Round != 1 || first.Decision != "ready_to_close" || !strings.Contains(first.EN, "Closure recommended") || !strings.Contains(first.ZH, "建议关单") {
		t.Fatal("missing first round recommendation")
	}
	old := s.read()
	plain := request(h, "GET", "/api/cases/"+id+"/brief")
	want, ok := old.brief(id)
	if !ok || plain.Code != 200 || !bytes.Equal(bytes.TrimSpace(plain.Body.Bytes()), bytes.TrimSpace(auditBytes(t, want))) {
		t.Fatal("ordinary response or v1 brief changed")
	}
	if res := request(h, "POST", "/api/reports", testSamples(t)[1]); res.Code != 200 {
		t.Fatal(res.Body)
	}
	if same := readCopyBrief(t, h, "", id, 200, "compare"); same != first {
		t.Fatal("unrelated report or audit position invalidated the text")
	}
	if res := request(h, "POST", "/api/advisories/sample/rollback"); res.Code != 200 {
		t.Fatal(res.Body)
	}
	latest := readCopyBrief(t, h, "", id, 200, "compare")
	if latest.Round != 2 || latest.Decision != "reopened" || latest.Content == first.Content || latest.Owner != first.Owner ||
		!strings.Contains(latest.EN, "Reopened") || !strings.Contains(latest.ZH, "已重开") || len(s.read().byID[id].Events) != 3 {
		t.Fatal("rollback not detected or history lost")
	}
	if previous, _ := old.brief(id); previous != want {
		t.Fatal("comparison rewrote prior evidence")
	}
	before := s.read().sequence
	readCopyBrief(t, h, "", id, 400, "bad")
	readCopyBrief(t, h, "", id, 400, "open", "compare")
	readCopyBrief(t, h, "", "missing", 404, "compare")
	if s.read().sequence != before {
		t.Fatal("invalid selection opened a brief")
	}
}

func TestBriefCopyPreservesSeparateReceiptAuthority(t *testing.T) {
	f := newDeliveryFixture(t)
	f.mandates(f.grant)
	f.open()
	f.assign(0, "local-operator")
	read := func(role, mode string, status int) copyableBrief {
		t.Helper()
		return readCopyBrief(t, f.h, f.key[role], f.id, status, mode)
	}
	before := f.s.read()
	b, _ := before.brief(f.id)
	grant, why := f.s.access.deliveryAuthority().authorize(before, before.byID[f.id], b)
	if grant == nil {
		t.Fatal(why)
	}
	compare := read("operator", "compare", 200)
	if compare.Confirmation != nil || compare.Confirmed != nil || compare.Owner != f.grant.Owner || compare.Assignee != f.grant.Assignee {
		t.Fatal("comparison granted a receipt capability or omitted identity")
	}
	after := f.s.read()
	if after.sequence != before.sequence+1 || after.inbox.delivery[f.id] != before.inbox.delivery[f.id] {
		t.Fatal("read audit lost or comparison advanced the delivery trail")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(grant), 409)
	opened := read("operator", "open", 200)
	if opened.Confirmation == nil || *opened.Confirmation != *grant || opened.Content != compare.Content || opened.Content == grant.Revision {
		t.Fatal("freshness changed the authorization digest")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(grant), 200)
	trail := f.s.read().inbox.delivery[f.id]
	if unchanged := read("operator", "compare", 200); unchanged != compare || trail != f.s.read().inbox.delivery[f.id] {
		t.Fatal("receipt state contaminated copy or was modified by comparison")
	}
	f.mandates()
	if current := read("operator", "compare", 200); current != compare {
		t.Fatal("receipt-only withdrawal changed the authorized text")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(grant), 409)
	read("viewer", "compare", 403)
	f.assign(1, "local-admin")
	read("operator", "compare", 403)
	transferred := read("admin", "compare", 200)
	if transferred.Content == compare.Content || transferred.Assignee != "local-admin" || transferred.Round != compare.Round {
		t.Fatal("reassignment not detected")
	}
	f.open()
	if restored := read("admin", "compare", 200); restored != transferred {
		t.Fatal("restart changed current summary")
	}
}

func TestBriefCopyChangesWhenOwnerMoves(t *testing.T) {
	f := newDeliveryFixture(t)
	before := readCopyBrief(t, f.h, f.key["admin"], f.id, 200, "open")
	transferFollow(f, "team-current", time.Minute)
	after := readCopyBrief(t, f.h, f.key["admin"], f.id, 200, "compare")
	if before.Owner == after.Owner || after.Owner != "team-current" || after.Content == before.Content || before.Round != after.Round {
		t.Fatal("same-round owner transfer not reflected")
	}
}
