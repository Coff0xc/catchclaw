package workbench

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAuditExportProtectedAdministratorOnly(t *testing.T) {
	f := auditWorkspace(t)
	f.seed(t, 1)
	initial := f.status(t)
	for _, op := range []string{"", "page", "receipt", "verify", "failed"} {
		for _, role := range []string{"", "operator", "viewer", "reviewer"} {
			want := 403
			if role == "" {
				want = 401
			}
			res := auditHTTP(f.h, f.tokens[role], op, initial.Revision, nil)
			if res.Code != want || res.Header().Get("Content-Disposition") != "" {
				t.Fatalf("unexpected %s %s status: %d", role, op, res.Code)
			}
		}
		if op != "" {
			f.call(t, op, "", nil, 409)
			f.call(t, op+"?scope=replace", initial.Revision, nil, 400)
		}
	}
	for _, config := range [][2]string{{"", ""}, {"", f.policy}, {t.TempDir(), ""}} {
		s, err := newSession(config[0], config[1])
		if err != nil {
			t.Fatal(err)
		}
		if res := auditHTTP(auditMux(s), f.tokens["admin"], "", "", nil); res.Code != 403 {
			t.Fatal("unprotected or memory workspace exported activity")
		}
		if err = s.close(); err != nil {
			t.Fatal(err)
		}
	}
	f.call(t, "page", initial.Revision, []byte("{}"), 400)
	f.call(t, "failed", initial.Revision, nil, 409)
	req := httptest.NewRequest("POST", "http://"+localHost+auditRoute+"/page", nil)
	req.Header.Set("Authorization", "Bearer "+f.tokens["admin"])
	req.Header.Add("X-CatchClaw-Revision", initial.Revision)
	req.Header.Add("X-CatchClaw-Revision", initial.Revision)
	res := httptest.NewRecorder()
	f.h.ServeHTTP(res, req)
	if res.Code != 409 || initial != f.status(t) {
		t.Fatal("ambiguous request changed cursor")
	}
}

func TestAuditExportRecheckBeforeDownloadRetryAndReceipt(t *testing.T) {
	f := auditWorkspace(t)
	f.seed(t, 2)
	policy := leasePolicy(t, f.policy)
	raw := f.call(t, "page", f.status(t).Revision, nil, 200)
	ack, err := AuditReceipt(raw)
	if err != nil {
		t.Fatal(err)
	}
	initial := f.status(t)
	for name, edit := range map[string]func(*accessPolicy){
		"revoked":    func(p *accessPolicy) { p.Users[0].Revoked = true },
		"renamed":    func(p *accessPolicy) { p.Users[0].Name = "another-admin" },
		"demoted":    func(p *accessPolicy) { p.Users[0].Role = "operator" },
		"expired":    func(p *accessPolicy) { p.Users[0].Expires = time.Now().UTC().Add(-time.Minute) },
		"new region": func(p *accessPolicy) { p.Scope.Region = "foreign" },
	} {
		t.Run(name, func(t *testing.T) {
			for _, op := range []struct {
				name string
				raw  []byte
			}{{"page", nil}, {"verify", raw}, {"receipt", ack}, {"failed", nil}} {
				changeDuringUpload(t, f.h, f.tokens["admin"], auditRoute+"/"+op.name, op.raw,
					map[string]string{"X-CatchClaw-Revision": initial.Revision}, func() {
						altered := leasePolicy(t, f.policy)
						edit(&altered)
						writeLeasePolicy(t, f.policy, altered)
					})
				writeLeasePolicy(t, f.policy, policy)
				if initial != f.status(t) {
					t.Fatal("policy change during transfer advanced cursor")
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("POST", "http://"+localHost+auditRoute+"/receipt", bytes.NewReader(ack)).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+f.tokens["admin"])
	req.Header.Set("X-CatchClaw-Revision", initial.Revision)
	cancel()
	res := httptest.NewRecorder()
	f.h.ServeHTTP(res, req)
	if res.Code != 401 || initial != f.status(t) {
		t.Fatal("canceled request acknowledged page")
	}
}

func TestAuditExportRejectsSameLookingSources(t *testing.T) {
	stamp := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	seed := func(f *auditFixture, at time.Time) {
		t.Helper()
		p := leasedActor(t, f.s, f.tokens["operator"])
		c := logChange(p, "original", "", "sensitive-fixture")
		c.At = at
		f.s.mu.Lock()
		defer f.s.mu.Unlock()
		if err := f.s.commit(f.s.current, c); err != nil {
			t.Fatal(err)
		}
	}
	origin := auditWorkspace(t)
	seed(origin, stamp)
	originalHead := origin.s.read().head
	page := origin.call(t, "page", origin.status(t).Revision, nil, 200)
	receipt, err := AuditReceipt(page)
	if err != nil {
		t.Fatal(err)
	}
	original := origin.status(t)
	for _, attr := range []string{"tenant", "region", "environment", "same-scope", "identical-journal"} {
		t.Run(attr, func(t *testing.T) {
			f := auditWorkspace(t)
			p := leasePolicy(t, f.policy)
			at := stamp
			switch attr {
			case "tenant":
				p.Scope.TenantID = "second-tenant"
			case "region":
				p.Scope.Region = "second-region"
			case "environment":
				p.Scope.Environment = "second-environment"
			case "same-scope":
				at = at.Add(time.Second)
			}
			writeLeasePolicy(t, f.policy, p)
			f.dir = t.TempDir()
			f.open(t)
			seed(f, at)
			if attr != "same-scope" && f.s.read().head != originalHead {
				t.Fatal("test did not isolate the scope")
			}
			f.call(t, "page", f.status(t).Revision, nil, 200)
			active := f.status(t)
			if active.SourceID == original.SourceID || active.Revision == original.Revision || active.BatchID == original.BatchID {
				t.Fatal("source identity collision")
			}
			f.call(t, "receipt", original.Revision, receipt, 409)
			f.call(t, "verify", active.Revision, page, 409)
			f.call(t, "receipt", active.Revision, receipt, 409)
			if active != f.status(t) {
				t.Fatal("foreign receipt advanced another source")
			}
		})
	}
}

func TestAuditExportConcurrentSingleTransition(t *testing.T) {
	f := auditWorkspace(t)
	f.seed(t, 2)
	revision := f.status(t).Revision
	compete := func(op string, body []byte) []byte {
		t.Helper()
		results := make(chan *httptest.ResponseRecorder, 8)
		for range cap(results) {
			go func() { results <- auditHTTP(f.h, f.tokens["admin"], op, revision, body) }()
		}
		var success []byte
		winners := 0
		for range cap(results) {
			res := <-results
			switch res.Code {
			case http.StatusOK:
				winners++
				success = res.Body.Bytes()
			case http.StatusConflict:
			default:
				t.Fatalf("unexpected concurrent response %d", res.Code)
			}
		}
		if winners != 1 {
			t.Fatalf("%d successful %s operations", winners, op)
		}
		return success
	}
	raw := compete("page", nil)
	if f.s.read().sequence != 3 {
		t.Fatal("duplicate pending marker")
	}
	receipt, err := AuditReceipt(raw)
	if err != nil {
		t.Fatal(err)
	}
	revision = f.status(t).Revision
	compete("receipt", receipt)
	if f.s.read().sequence != 4 || f.status(t).Through != 2 {
		t.Fatal("non-atomic receipt")
	}
}
