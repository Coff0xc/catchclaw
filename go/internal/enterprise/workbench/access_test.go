package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makePolicy(t *testing.T) (string, map[string]string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.json")
	var buf bytes.Buffer
	args := []string{"--init-access", path}
	if err := Run(args, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	var output struct {
		Tokens map[string]string `json:"tokens"`
	}
	if json.Unmarshal(buf.Bytes(), &output) != nil || len(output.Tokens) != 4 {
		t.Fatal("missing temporary credentials")
	}
	if err := Run(args, &buf, io.Discard); err == nil {
		t.Fatal("overwrote a policy")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range output.Tokens {
		if len(value) < 26 || bytes.Contains(raw, []byte(value)) {
			t.Fatal("credentials in policy")
		}
	}
	return path, output.Tokens
}

func protectedRequest(h http.Handler, token, method, path, body string) *httptest.ResponseRecorder {
	res := httptest.NewRecorder()
	req := httptest.NewRequest(method, "http://"+localHost+path, strings.NewReader(body))
	req.Header.Set("Origin", "http://"+localHost)
	req.Header.Set("X-CatchClaw-Session", "synthetic")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	h.ServeHTTP(res, req)
	return res
}

func subjectID(t *testing.T, s *session, subject string) string {
	t.Helper()
	for _, c := range s.read().Cases {
		if c.Subject == subject {
			return c.ID
		}
	}
	t.Fatalf("missing subject %q", subject)
	return ""
}

func TestScopedLocalAccess(t *testing.T) {
	path, tokens := makePolicy(t)
	dir := t.TempDir()
	s, err := newSession(dir, path)
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	check := func(role, verb, route string, status int) {
		t.Helper()
		res := protectedRequest(h, tokens[role], verb, route, "")
		if res.Code != status {
			t.Fatalf("%s %s %s: got %d, want %d", role, verb, route, res.Code, status)
		}
	}
	check("", "GET", "/api/cases", 401)
	check("", "GET", "/api/cases?token="+tokens["admin"], 401)
	check("viewer", "POST", "/api/sample", 403)
	check("reviewer", "POST", "/api/sample", 403)
	check("operator", "POST", "/api/sample", 200)
	if len(s.read().Cases) != 13 || len(s.read().Artifacts) != 9 {
		t.Fatal("failed to isolate sample tenant")
	}
	id := subjectID(t, s, "support-mcp")
	route := "/api/cases/" + id
	check("viewer", "GET", route, 200)
	check("viewer", "GET", route+"/material", 403)
	check("viewer", "GET", "/api/reports/r1", 403)
	check("viewer", "HEAD", "/api/%72eports/r1", 403)
	check("viewer", "POST", route+"/handoff", 403)
	check("viewer", "POST", route+"/verify/follow", 403)
	check("operator", "POST", route+"/verify/follow", 403)
	check("operator", "GET", "/api/audit", 403)
	check("operator", "GET", "/api/reports/r1", 200)
	check("reviewer", "GET", route+"/material", 200)
	check("reviewer", "POST", route+"/verify/follow", 200)
	check("admin", "GET", "/api/audit", 200)
	before := s.read()
	if before.sequence != 4 {
		t.Fatalf("wrong audit count %d", before.sequence)
	}
	adminReq := httptest.NewRequest("POST", "http://"+localHost+"/api/reports", nil)
	adminReq.Header.Set("Authorization", "Bearer "+tokens["admin"])
	admin, ok := s.access.authenticate(adminReq)
	if !ok {
		t.Fatal("missing authorized administrator")
	}
	if _, err := s.publish(testSamples(t), admin, "import"); err == nil || s.read().head != before.head {
		t.Fatal("mixed scope batch accepted or partially published")
	}
	policy, err := readPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	save := func(p accessPolicy) {
		t.Helper()
		b, err := json.Marshal(p)
		if err != nil || os.WriteFile(path, b, 0600) != nil {
			t.Fatal("save policy")
		}
	}
	policy.Users[0].Revoked = true
	policy.Users[1].Expires = time.Now().UTC().Add(-time.Second)
	save(policy)
	check("admin", "GET", route, 401)
	check("admin", "GET", "/api/reports/r1", 401)
	check("operator", "POST", "/api/sample", 401)
	check("reviewer", "GET", route, 200)
	policy.Scope.Region = "other"
	save(policy)
	check("reviewer", "GET", route, 401)
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, ""} {
		if opened, err := newSession(dir, p); err == nil {
			_ = opened.close()
			t.Fatal("rebound or unprotected stored tenant")
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "workspace.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range tokens {
		if bytes.Contains(raw, []byte(token)) {
			t.Fatal("credential persisted in journal")
		}
	}
}

func TestAccessFailsClosedOnAmbiguity(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := readPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	policy.Users[1].Digest = policy.Users[0].Digest
	raw, _ := json.Marshal(policy)
	for _, data := range [][]byte{raw, []byte("{}"), []byte("{")} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if res := protectedRequest(s.handler(localHost), tokens["admin"], "GET", "/api/cases", ""); res.Code != 401 {
			t.Fatal(res.Code)
		}
	}
	for _, args := range [][]string{{"--check"}, {"--reports", "sample", "--access", path}, {"--reports", "sample", "--state", t.TempDir()}, {"--tenant", "other"}, {"--init-access", path, "--port", "42"}} {
		if err := Run(args, io.Discard, io.Discard); err == nil {
			t.Fatal("incompatible options were ignored")
		}
	}
}
