package nuclei

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestMatchMatcher(t *testing.T) {
	if !matchMatcher(Matcher{Type: "word", Words: []string{"dify"}}, `hello dify`, 200) {
		t.Fatal("word or")
	}
	if matchMatcher(Matcher{Type: "word", Words: []string{"a", "b"}, Condition: "and"}, "a only", 200) {
		t.Fatal("and should fail")
	}
	if !matchMatcher(Matcher{Type: "status", Status: []int{200, 204}}, "x", 204) {
		t.Fatal("status")
	}
	if matchMatcher(Matcher{Type: "status", Status: []int{200}}, "x", 404) {
		t.Fatal("status miss")
	}
}

func TestSetPinnedTargetKeepsHostButDialsPinnedIP(t *testing.T) {
	seenHost := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost <- r.Host
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	runner := NewRunner("")
	runner.client.Timeout = time.Second
	runner.SetPinnedTarget("rebind.invalid", "127.0.0.1")
	if _, err := runner.doHTTP(http.MethodGet, "http://rebind.invalid:"+port+"/", nil, ""); err != nil {
		t.Fatalf("pinned request failed: %v", err)
	}
	select {
	case host := <-seenHost:
		if host != "rebind.invalid:"+port {
			t.Fatalf("Host header = %q", host)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not receive request")
	}
}

func TestLoadAndRunTemplate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/ping" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"ok":true,"dify":1}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	yml := []byte(`
id: testdify
info:
  name: test
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/api/ping"
    matchers:
      - type: word
        words:
          - "dify"
`)
	if err := os.WriteFile(filepath.Join(dir, "t.yaml"), yml, 0o600); err != nil {
		t.Fatal(err)
	}
	r := NewRunner(dir)
	if err := r.LoadTemplates(); err != nil {
		t.Fatal(err)
	}
	if len(r.Templates) != 1 || r.Templates[0].ID != "testdify" {
		t.Fatalf("loaded %#v", r.Templates)
	}
	hit, err := r.RunTemplate(r.Templates[0], srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if hit == nil || hit.TemplateID != "testdify" {
		t.Fatalf("hit = %#v", hit)
	}
}

func TestMatcherSemantics(t *testing.T) {
	view := responseView{
		Body:    "alpha beta",
		Headers: "HTTP/1.1 200 OK\nX-Test: enabled\n",
		All:     "HTTP/1.1 200 OK\nX-Test: enabled\n\nalpha beta",
		Status:  200,
	}
	if matchMatcherView(Matcher{Type: "word", Words: []string{"alpha"}, Negative: true}, view) {
		t.Fatal("negative word matcher matched")
	}
	if !matchMatcherView(Matcher{Type: "regex", Regex: []string{`alpha\s+beta`}}, view) {
		t.Fatal("regex matcher missed")
	}
	if !matchMatcherView(Matcher{Type: "word", Part: "header", Words: []string{"x-test: enabled"}, CaseInsensitive: true}, view) {
		t.Fatal("case-insensitive header matcher missed")
	}
	if !matchMatcherView(Matcher{Type: "status", Status: []int{404}, Negative: true}, view) {
		t.Fatal("negative status matcher missed")
	}
	matchers := []Matcher{
		{Type: "status", Status: []int{200}},
		{Type: "word", Words: []string{"error"}, Negative: true},
	}
	if !matchesGroup(matchers, "and", view) {
		t.Fatal("matcher group and failed")
	}
	matchers = append(matchers, Matcher{Type: "word", Words: []string{"missing"}})
	if matchesGroup(matchers, "and", view) {
		t.Fatal("matcher group and should fail")
	}
}

func TestRecursiveMultiDocumentRawHTTP(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/create" || r.Header.Get("Authorization") != "Bearer sekrit" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var payload map[string]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload["name"] != "demo" {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"abc123","created":true}`)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	nested := filepath.Join(dir, "nested")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	document := []byte(`
id: raw-http
info:
  name: Raw HTTP
  severity: high
variables:
  name: demo
http:
  - raw:
      - |
        POST /create HTTP/1.1
        Host: {{Hostname}}
        Authorization: Bearer {{token}}
        Content-Type: application/json

        {"name":"{{name}}"}
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words: ["created"]
    extractors:
      - type: json
        name: created_id
        json: [".id"]
---
id: second-document
info:
  name: Second
  severity: info
http:
  - path: ["{{BaseURL}}/second"]
    matchers:
      - type: status
        status: [200]
`)
	if err := os.WriteFile(filepath.Join(nested, "templates.yaml"), document, 0o600); err != nil {
		t.Fatal(err)
	}

	runner := NewRunner(dir)
	runner.SetVariable("token", "sekrit")
	if err := runner.LoadTemplates(); err != nil {
		t.Fatal(err)
	}
	if len(runner.Templates) != 2 {
		t.Fatalf("loaded %d templates, want 2", len(runner.Templates))
	}
	hit, err := runner.RunTemplate(runner.Templates[0], srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if hit == nil || hit.Extracted["created_id"] != "abc123" {
		t.Fatalf("hit = %#v", hit)
	}
	if requests.Load() != 1 {
		t.Fatalf("requests = %d, want 1", requests.Load())
	}
}

func TestPayloadAttackAndWebSocketTemplate(t *testing.T) {
	var authAttempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth":
			authAttempts.Add(1)
			if r.Header.Get("Authorization") != "Bearer good" {
				http.Error(w, "denied", http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, "ok")
		case "/ws":
			if r.Header.Get("Authorization") != "Bearer ws-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			_, raw, err := conn.Read(context.Background())
			if err != nil {
				return
			}
			var message map[string]interface{}
			_ = json.Unmarshal(raw, &message)
			response, _ := json.Marshal(map[string]interface{}{
				"id": message["id"],
				"result": map[string]interface{}{
					"nodes": []map[string]string{{"nodeId": "node-1"}},
				},
			})
			_ = conn.Write(context.Background(), websocket.MessageText, response)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	httpTemplate := &Template{
		ID: "payload-test", Info: TemplateInfo{Name: "Payload Test", Severity: "high"},
		HTTP: []HTTPRequest{{
			Method: "POST", Path: []string{"{{BaseURL}}/auth"}, Body: `{}`,
			Headers: map[string]string{"Authorization": "Bearer §token§"},
			Attack:  "sniper", Payloads: map[string][]string{"token": {"bad", "good"}},
			Matchers: []Matcher{{Type: "status", Status: []int{200}}},
		}},
	}
	runner := NewRunner(".")
	hit, err := runner.RunTemplate(httpTemplate, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if hit == nil || authAttempts.Load() != 2 {
		t.Fatalf("payload hit=%#v attempts=%d", hit, authAttempts.Load())
	}

	wsTemplate := &Template{
		ID: "ws-test", Info: TemplateInfo{Name: "WS Test", Severity: "high"},
		Websocket: []WebSocketRequest{{
			Address:           "{{scheme}}://{{Hostname}}/ws",
			Headers:           map[string]string{"Authorization": "Bearer {{token}}"},
			Inputs:            []WebSocketInput{{Data: `{"id":1,"method":"nodes.list"}`}},
			MatchersCondition: "and",
			Matchers: []Matcher{
				{Type: "word", Words: []string{"nodeId"}},
				{Type: "word", Negative: true, Words: []string{"unauthorized"}},
			},
		}},
	}
	runner.SetVariable("token", "ws-token")
	hit, err = runner.RunTemplate(wsTemplate, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if hit == nil || !strings.HasPrefix(hit.URL, "ws://") || !strings.Contains(hit.Evidence, "node-1") {
		t.Fatalf("websocket hit = %#v", hit)
	}
}
