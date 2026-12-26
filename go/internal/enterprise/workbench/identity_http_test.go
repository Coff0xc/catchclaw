package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestIdentityHTTPFlowAndBoundary(t *testing.T) {
	f := newIdentityFixture(t)
	for _, token := range []string{"", f.tokens["admin"], "provider-token"} {
		res := f.request("GET", "/api/session", token, "", nil)
		if res.Code != 401 || res.Header().Get("X-CatchClaw-Identity") != "oidc" || strings.Contains(res.Body.String(), "subject-") {
			t.Fatal("authentication type or refusal")
		}
	}
	check := func(want int, method, path, token, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		res := f.request(method, path, token, body, edit)
		if res.Code != want || res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("Referrer-Policy") != "no-referrer" || res.Header().Get("Set-Cookie") != "" || res.Header().Get("Location") != "" {
			t.Fatalf("identity status %d, expected %d", res.Code, want)
		}
		return res
	}
	crossSite := func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }
	check(403, "POST", identityStart, "", "", crossSite)
	check(403, "POST", identityStart, "", "", func(r *http.Request) { r.Header.Add("Origin", "https://other.invalid") })
	check(403, "POST", identityStart, "", "", func(r *http.Request) { r.Header.Del("X-CatchClaw-Session") })
	check(403, "POST", identityStart, "", "", func(r *http.Request) { r.Header.Add("X-CatchClaw-Session", "synthetic") })
	check(403, "GET", "/api/session", "", "", crossSite)
	check(400, "POST", identityStart+"?role=admin", "", "", nil)
	check(400, "POST", "/api/identity/%73tart", "", "", nil)
	check(400, "POST", identityStart, f.tokens["admin"], "", nil)
	check(400, "POST", identityStart, "", "unexpected", nil)
	check(400, "POST", identityFinish, "", strings.Repeat("z", 129), nil)
	check(400, "POST", identityFinish, "", "", nil)

	start, path := f.begin(t)
	check(400, "HEAD", path, "", "", nil)
	check(400, "GET", path, "", "", func(r *http.Request) { r.Host = "other.invalid" })
	check(400, "GET", path, "", "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "iframe") })
	check(400, "GET", path, "", "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "cors") })
	check(400, "GET", strings.Replace(path, "callback", "%63allback", 1), "", "", nil)
	check(400, "GET", path, f.tokens["admin"], "", nil)
	page := check(200, "GET", path, "", "", nil)
	if !strings.Contains(page.Body.String(), "/assets/identity-return.js") || strings.Contains(page.Body.String(), "code=") ||
		strings.Contains(page.Body.String(), start.Proof) || strings.Contains(page.Body.String(), f.cfg.Issuer) ||
		!strings.Contains(page.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("callback reflected data or allowed framing")
	}
	check(400, "GET", path, "", "", nil)
	check(403, "POST", identityFinish, "", start.Proof, crossSite)
	check(403, "POST", identityFinish, "", "wrong-proof", nil)
	res := check(200, "POST", identityFinish, "", start.Proof, nil)
	var out map[string]string
	if json.Unmarshal(res.Body.Bytes(), &out) != nil || len(out) != 1 || !strings.HasPrefix(out["token"], "ccid_") || strings.Contains(res.Body.String(), "provider-") {
		t.Fatal("unexpected session response")
	}
	check(403, "POST", identityFinish, "", start.Proof, nil)
	token := out["token"]
	check(200, "GET", "/api/session", token, "", nil)
	check(401, "GET", "/api/session", token, "", func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+token) })
	check(403, "POST", identityLogout, token, "", crossSite)
	check(200, "GET", "/api/session", token, "", nil)
	check(204, "POST", identityLogout, token, "", nil)
	check(204, "POST", identityLogout, token, "", nil)
	check(401, "GET", "/api/session", token, "", nil)
	f.provider.mu.Lock()
	defer f.provider.mu.Unlock()
	if f.provider.exchanges != 1 {
		t.Fatal("unexpected upstream exchange count")
	}
}

func TestIdentityPermissionsHandoffAndReactivation(t *testing.T) {
	f := newIdentityFixture(t)
	admin, op, viewer, review := f.login(t, "admin"), f.login(t, "operator"), f.login(t, "viewer"), f.login(t, "reviewer")
	for _, tc := range []struct {
		token, method, path string
		want                int
	}{
		{viewer, "POST", "/api/sample", 403}, {review, "POST", "/api/sample", 403}, {op, "POST", "/api/sample", 200},
		{viewer, "GET", "/api/cases", 200}, {op, "GET", "/api/audit", 403}, {admin, "GET", "/api/audit", 200},
	} {
		if res := f.request(tc.method, tc.path, tc.token, "", nil); res.Code != tc.want {
			t.Fatalf("role check %s %d", tc.path, res.Code)
		}
	}
	views := f.request("GET", "/api/cases", op, "", nil)
	var v workspaceView
	if views.Code != 200 || json.Unmarshal(views.Body.Bytes(), &v) != nil || !slices.Equal(v.Assignees, []string{"local-admin", "local-operator"}) ||
		v.Actor.Name != "local-operator" || strings.Contains(views.Body.String(), "subject-operator") {
		t.Fatal("directory or subject leak")
	}
	route := "/api/cases/" + subjectID(t, f.s, "support-mcp")
	if f.request("POST", route+"/verify/follow", op, "", nil).Code != 403 || f.request("POST", route+"/verify/follow", review, "", nil).Code != 200 {
		t.Fatal("independent reviewer permission")
	}
	cmd, _ := json.Marshal(assignmentCommand{Action: "assign", Assignee: "local-operator", Due: time.Now().UTC().Add(time.Hour), Reference: "OPS-123"})
	if f.request("POST", route+"/handoff", admin, string(cmd), nil).Code != 200 ||
		f.request("POST", route+"/handoff", op, `{"version":1,"action":"acknowledge","reference":"OPS-124"}`, nil).Code != 200 {
		t.Fatal("directory handoff")
	}
	actor := leasedActor(t, f.s, admin)
	binding := f.s.access.operatorRevisions()["local-operator"]
	if binding == "" || !f.s.access.currentBinding(actor, "local-operator", binding) {
		t.Fatal("missing live approval")
	}
	f.dir.Generation++
	f.dir.Groups.Resources[1].Members = []identity.Member{}
	f.writeDirectory(t)
	if f.s.access.currentBinding(actor, "local-operator", binding) || !slices.Equal(f.s.access.assignees(), []string{"local-admin"}) {
		t.Fatal("old assignee still eligible")
	}
	f.dir.Generation++
	f.dir.Groups.Resources[1].Members = []identity.Member{{Value: "user-operator", Type: "User"}}
	f.writeDirectory(t)
	if f.request("GET", "/api/session", op, "", nil).Code != 401 || f.request("GET", "/api/session", admin, "", nil).Code != 200 ||
		f.s.access.currentBinding(actor, "local-operator", binding) || !f.s.access.currentAssignment(actor, "local-operator") {
		t.Fatal("reinstatement granted an old login or binding")
	}
	rejoined := f.login(t, "operator")
	if rejoined == op || f.request("GET", "/api/session", rejoined, "", nil).Code != 200 {
		t.Fatal("new authorization unavailable")
	}
}

func TestIdentityRevocationBeforeWriteOrDownload(t *testing.T) {
	f := newIdentityFixture(t)
	token := f.login(t, "operator")
	changeDuringUpload(t, f.s.handler(localHost), token, "/api/analysis/catalog/upload", catalog.Sample(), nil, func() {
		f.dir.Generation++
		f.dir.Users.Resources[1].Active = false
		f.writeDirectory(t)
	})
	if w := f.s.read(); w.sequence != 0 || len(w.analyses) != 0 || len(w.audit) != 0 {
		t.Fatal("revoked mutation became visible")
	}
	admin := f.login(t, "admin")
	endpoint := f.s.guard(evidenceAccess, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Disposition", "attachment; filename=sensitive")
		w.Header().Set("Content-Length", "11")
		f.dir.Generation++
		f.dir.Complete = false
		f.writeDirectory(t)
		_, _ = w.Write([]byte("hidden-body"))
	})
	res := protectedRequest(endpoint, admin, "GET", "/api/cases", "")
	if res.Code != 401 || res.Header().Get("X-CatchClaw-Identity") != "oidc" || res.Header().Get("Content-Disposition") != "" || res.Header().Get("Content-Length") != "" || bytes.Contains(res.Body.Bytes(), []byte("hidden-body")) {
		t.Fatal("attachment disclosed after incomplete export")
	}
	if f.request("POST", identityStart, "", "", nil).Code != 403 {
		t.Fatal("directory unavailable but login started")
	}
	if f.request("POST", identityLogout, admin, "", nil).Code != 204 {
		t.Fatal("logout requires directory")
	}
	f.dir.Complete = true
	f.writeDirectory(t)
	if f.request("GET", "/api/session", admin, "", nil).Code != 401 {
		t.Fatal("logout not durable in process")
	}
}

func TestIdentityLocalChangeDuringTLSExchange(t *testing.T) {
	f := newIdentityFixture(t)
	start, path := f.begin(t)
	if f.request("GET", path, "", "", nil).Code != 200 {
		t.Fatal("callback")
	}
	p := leasePolicy(t, f.policy)
	p.Users[1].Revoked = true
	raw, _ := json.Marshal(p)
	f.provider.mu.Lock()
	f.provider.beforeToken = func() {
		if err := os.WriteFile(f.policy, raw, 0600); err != nil {
			t.Error(err)
		}
	}
	f.provider.mu.Unlock()
	if res := f.request("POST", identityFinish, "", start.Proof, nil); res.Code != 403 || strings.Contains(res.Body.String(), "ccid_") {
		t.Fatal("released session despite policy change")
	}
}

func TestIdentityOptInAndSiblingFiles(t *testing.T) {
	for _, bad := range []string{"../other.json", `..\other.json`, "/abs.json", "C:alternate.json", "bad\x00.json", "policy.*.json", ".hidden.json", "not-a-config"} {
		if validIdentityFile(bad) {
			t.Fatal("allowed non-sibling or ambiguous file")
		}
	}
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	local := leasedActor(t, s, tokens["admin"])
	if res := protectedRequest(s.handler(localHost), "", "POST", identityStart, ""); res.Code != 404 {
		t.Fatal("identity unexpectedly enabled")
	}
	p := leasePolicy(t, path)
	p.Identity = "identity.json"
	writeLeasePolicy(t, path, p)
	if _, err := openAccess(path, p); err == nil || s.access.current(local) || len(s.access.assignees()) != 0 || len(s.access.operatorRevisions()) != 0 ||
		protectedRequest(s.handler(localHost), tokens["admin"], "GET", "/api/session", "").Code != 401 {
		t.Fatal("local login survived identity change")
	}
	if _, ok := s.access.identityPrincipal(evidence.HashBytes([]byte(tokens["admin"])), nil); ok {
		t.Fatal("local token treated as a directory credential")
	}
}
