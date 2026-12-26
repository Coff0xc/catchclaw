package workbench

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
)

// Signal only after the protected handler has authenticated and consumed
// the entire request. The test holds the normal workspace writer lock.
type tenantQueuedBody struct {
	io.Reader
	reached chan struct{}
	once    sync.Once
}

func (b *tenantQueuedBody) Read(buf []byte) (int, error) {
	n, err := b.Reader.Read(buf)
	if err == io.EOF {
		b.once.Do(func() { close(b.reached) })
	}
	return n, err
}

// Stop a real download after the attachment has been chosen, before its
// guarded writer publishes the first response byte.
type tenantDelayedDownload struct {
	*httptest.ResponseRecorder
	ready, release chan struct{}
	once           sync.Once
}

func (w *tenantDelayedDownload) Header() http.Header {
	h := w.ResponseRecorder.Header()
	if h.Get("Content-Disposition") != "" {
		w.once.Do(func() { close(w.ready); <-w.release })
	}
	return h
}

func tenantSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(10 * time.Second):
		t.Fatal("workspace request did not reach its synchronization point")
	}
}

func tenantDenied(t *testing.T, r *httptest.ResponseRecorder) {
	t.Helper()
	if r.Code != 401 || r.Header().Get("X-CatchClaw-Identity") != "oidc" || r.Header().Get("Content-Disposition") != "" ||
		r.Header().Get("Content-Length") != "" || r.Body.String() != "a current local access token is required\n" {
		t.Fatalf("revoked response exposed a payload or headers, HTTP %d", r.Code)
	}
}

func tenantRevokeWhileQueued(t *testing.T, a, b *tenantSite) {
	t.Helper()
	ack := []byte(`{"version":1,"action":"acknowledge","reference":"ack-202"}`)
	old := a.loginTokens["operator"]
	before := a.s.read()
	late := &tenantDelayedDownload{ResponseRecorder: httptest.NewRecorder(), ready: make(chan struct{}), release: make(chan struct{})}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		a.h.ServeHTTP(late, tenantRequest("GET", "/api/priority/template/"+a.caseID, old, nil))
	}()
	body := &tenantQueuedBody{Reader: bytes.NewReader(ack), reached: make(chan struct{})}
	queued := httptest.NewRecorder()
	committed := make(chan struct{})
	members := a.dir.Groups.Resources[1].Members
	func() {
		defer close(late.release)
		tenantSignal(t, late.ready)
		a.s.mu.Lock()
		defer a.s.mu.Unlock()
		go func() {
			defer close(committed)
			a.h.ServeHTTP(queued, tenantRequest("POST", a.route+"/handoff", old, body))
		}()
		tenantSignal(t, body.reached)
		a.dir.Generation++
		a.dir.Users.Resources[1].Active = false
		a.dir.Groups.Resources[1].Members = []identity.Member{}
		a.writeDirectory(t)
		a.call(t, "GET", "/api/session", "operator", nil, 401)
		// The same account name is independently entitled in B. A's
		// outstanding writer and delayed reader must never block B.
		b.call(t, "POST", b.route+"/handoff", "operator", ack, 200)
	}()
	tenantSignal(t, committed)
	tenantSignal(t, finished)
	tenantDenied(t, queued)
	tenantDenied(t, late.ResponseRecorder)
	if a.s.read().head != before.head || len(a.s.read().history[a.caseID]) != 1 || len(b.s.read().history[b.caseID]) != 2 {
		t.Fatal("queued revocation crossed a tenant or was committed")
	}
	a.dir.Generation++
	a.dir.Groups.Resources[1].Members = members
	a.writeDirectory(t)
	a.call(t, "POST", a.route+"/handoff", "operator", ack, 401)
	a.dir.Generation++
	a.dir.Users.Resources[1].Active = true
	a.writeDirectory(t)
	a.call(t, "POST", a.route+"/handoff", "operator", ack, 401)
	fresh := a.login(t, "operator")
	if old == fresh {
		t.Fatal("reauthorization reused a stale session")
	}
	a.loginTokens["operator"] = fresh
	a.call(t, "POST", a.route+"/handoff", "operator", ack, 200)
	a.call(t, "POST", a.route+"/handoff", "operator", ack, 409)
	tenantDenied(t, protectedRequest(a.h, old, "GET", "/api/reports/r1", ""))
	if a.s.read().sequence != before.sequence+1 || len(a.s.read().history[a.caseID]) != 2 {
		t.Fatal("retry lost a handoff or committed it more than once")
	}
}

func tenantConcurrentAccess(t *testing.T, a, b *tenantSite) {
	t.Helper()
	type call struct {
		site, peer *tenantSite
		req        *http.Request
		out        *httptest.ResponseRecorder
	}
	var ready sync.WaitGroup
	var done sync.WaitGroup
	start := make(chan struct{})
	var calls []call
	launch := func(site, peer *tenantSite, method, path, role string, data []byte) {
		q := call{site, peer, tenantRequest(method, path, site.loginTokens[role], bytes.NewReader(data)), httptest.NewRecorder()}
		calls = append(calls, q)
		ready.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			q.site.h.ServeHTTP(q.out, q.req)
		}()
	}
	seen := map[*tenantSite]string{a: a.caseID, b: b.pending}
	before := map[*tenantSite]uint64{a: a.s.read().sequence, b: b.s.read().sequence}
	for _, pair := range [][2]*tenantSite{{a, b}, {b, a}} {
		s, p := pair[0], pair[1]
		id := seen[s]
		rev := s.s.read().inbox.changed[id].Revision
		raw := auditBytes(t, map[string]uint64{"revision": rev})
		for range 4 {
			launch(s, p, "GET", "/api/home", "viewer", nil)
			launch(s, p, "GET", s.route, "operator", nil)
			launch(s, p, "GET", "/api/reports/r1", "operator", nil)
			launch(s, p, "GET", "/api/analysis/catalog", "operator", nil)
			launch(s, p, "GET", "/api/priority/template", "operator", nil)
			launch(s, p, "POST", "/api/cases/"+id+"/read", "viewer", raw)
		}
	}
	ready.Wait()
	close(start)
	done.Wait()
	for _, call := range calls {
		raw := call.out.Body.Bytes()
		if call.out.Code != 200 || bytes.Contains(raw, []byte(call.peer.tenant)) || bytes.Contains(raw, []byte(call.peer.caseID)) || bytes.Contains(raw, []byte(call.peer.pending)) {
			t.Fatalf("concurrent %s failed scope validation, HTTP %d", call.req.URL.Path, call.out.Code)
		}
		if call.req.URL.Path == "/api/reports/r1" && !bytes.Equal(raw, call.site.original) {
			t.Fatal("same report slot returned a peer's original")
		}
		if call.req.Method == "GET" && !bytes.Contains(raw, []byte(call.site.tenant)) {
			t.Fatal("missing expected tenant on read", call.req.URL.Path)
		}
	}
	for s, id := range seen {
		if s.s.read().sequence != before[s]+5 {
			t.Fatal("four original reads and one notice acknowledgement expected")
		}
		home := parseAudit[workspaceView](t, s.call(t, "GET", "/api/home", "viewer", nil, 200))
		if home.Scope == nil || *home.Scope != s.s.access.scope || home.Overview == nil || len(home.Overview.Notices) != 5 || len(home.Overview.Sources) == 0 {
			t.Fatal("incomplete home projection")
		}
		for _, n := range home.Overview.Notices {
			if (n.ID == id) == n.Unread {
				t.Fatal("inbox acknowledgement affected another case")
			}
		}
	}
	t.Logf("concurrent protected requests=%d, reads=40 (8 originals), writes=8, persisted inbox marks=2, foreign responses=0", len(calls))
}
