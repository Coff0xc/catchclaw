package workbench

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/refundreview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func writeLeasePolicy(t *testing.T, path string, p accessPolicy) {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func leasePolicy(t *testing.T, path string) accessPolicy {
	t.Helper()
	p, err := readPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func leasedActor(t *testing.T, s *session, token string) principal {
	t.Helper()
	req := httptest.NewRequest("GET", "http://"+localHost+"/api/cases", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	p, ok := s.access.authenticate(req)
	if !ok {
		t.Fatal("missing valid initial lease")
	}
	return p
}

// Simulate a slow upload deterministically. Authorization has already been
// checked when the handler first tries to read the body.
type leaseBody struct {
	body   io.Reader
	change func()
}

func (b *leaseBody) Read(dst []byte) (int, error) {
	if b.change != nil {
		b.change()
		b.change = nil
	}
	return b.body.Read(dst)
}

func changeDuringUpload(t *testing.T, h http.Handler, token, path string, raw []byte, headers map[string]string, change func()) {
	t.Helper()
	b := &leaseBody{bytes.NewReader(raw), change}
	req := httptest.NewRequest("POST", "http://"+localHost+path, b)
	req.Header.Set("Origin", "http://"+localHost)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-CatchClaw-Session", "synthetic")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	if b.change != nil || res.Code != 401 || res.Header().Get("WWW-Authenticate") == "" || res.Body.String() != "a current local access token is required\n" {
		t.Fatalf("expected rejection after reading %s, got %d", path, res.Code)
	}
}

func TestAnalysisLeaseAtPublicationAndRetry(t *testing.T) {
	for _, dir := range []string{"", t.TempDir()} {
		path, tokens := makePolicy(t)
		s, err := newSession(dir, path)
		if err != nil {
			t.Fatal(err)
		}
		h := s.handler(localHost)
		original := leasePolicy(t, path)
		const route = "/api/analysis/catalog"
		for _, tc := range []struct {
			name  string
			alter func(*accessPolicy)
		}{
			{"revocation", func(p *accessPolicy) { p.Users[1].Revoked = true }},
			{"expiry", func(p *accessPolicy) { p.Users[1].Expires = time.Now().UTC().Add(-time.Hour) }},
			{"rotation", func(p *accessPolicy) { p.Users[1].Digest = evidence.HashBytes([]byte(strings.Repeat("a", 32))) }},
			{"renamed", func(p *accessPolicy) { p.Users[1].Name = "different-operator" }},
			{"changed role with same permission", func(p *accessPolicy) { p.Users[1].Role = "admin" }},
			{"scope", func(p *accessPolicy) { p.Scope.Region = "other-region" }},
			{"removed", func(p *accessPolicy) { p.Users = append(p.Users[:1], p.Users[2:]...) }},
			{"missing policy", nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				defer writeLeasePolicy(t, path, original)
				changeDuringUpload(t, h, tokens["operator"], route+"/upload", catalog.Sample(), nil, func() {
					if tc.alter == nil {
						if err := os.Remove(path); err != nil {
							t.Fatal(err)
						}
						return
					}
					p := leasePolicy(t, path)
					tc.alter(&p)
					writeLeasePolicy(t, path, p)
				})
				if w := s.read(); w.head != "" || w.sequence != 0 || len(w.analyses) != 0 || len(w.audit) != 0 {
					t.Fatal("unauthorized analysis or audit entry became visible")
				}
			})
		}
		res := protectedRequest(h, tokens["operator"], "POST", route+"/upload", string(catalog.Sample()))
		if res.Code != 200 {
			t.Fatal(res.Code)
		}
		w := s.read()
		digest := w.analyses["catalog"].digest
		if w.sequence != 1 || digest == "" {
			t.Fatal("valid retry did not publish once")
		}
		// saveAnalysis short-circuits repeated input. The response itself still
		// needs an active lease, even when no write transaction runs.
		changeDuringUpload(t, h, tokens["operator"], route+"/upload", catalog.Sample(), map[string]string{"X-CatchClaw-Revision": digest}, func() {
			p := leasePolicy(t, path)
			p.Users[1].Revoked = true
			writeLeasePolicy(t, path, p)
		})
		if s.read().head != w.head {
			t.Fatal("repeat changed analysis history")
		}
		writeLeasePolicy(t, path, original)
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
		if dir != "" {
			again, err := newSession(dir, path)
			if err != nil {
				t.Fatal(err)
			}
			if got := again.read(); got.head != w.head || got.sequence != 1 || got.analyses["catalog"].digest != digest {
				t.Fatal("analysis changed after restart")
			}
			if err := again.close(); err != nil {
				t.Fatal(err)
			}
			file, err := os.ReadFile(filepath.Join(dir, "workspace.db"))
			if err != nil {
				t.Fatal(err)
			}
			for _, token := range tokens {
				for _, secret := range []string{token, evidence.HashBytes([]byte(token))} {
					if bytes.Contains(file, []byte(secret)) || bytes.Contains(res.Body.Bytes(), []byte(secret)) {
						t.Fatal("credential or digest crossed the storage or response boundary")
					}
				}
			}
		}
	}
}

func TestLeaseRollbackOnEveryWritePath(t *testing.T) {
	for _, dir := range []string{"", t.TempDir()} {
		path, tokens := makePolicy(t)
		original := leasePolicy(t, path)
		s, err := newSession(dir, path)
		if err != nil {
			t.Fatal(err)
		}
		h := s.handler(localHost)
		revoke := func(role string) func() {
			return func() {
				p := leasePolicy(t, path)
				for i := range p.Users {
					if p.Users[i].Role == role {
						p.Users[i].Revoked = true
					}
				}
				writeLeasePolicy(t, path, p)
			}
		}
		check := func(role, route string, raw []byte, headers map[string]string) {
			t.Helper()
			before := s.read()
			queue := s.viewChecks()
			changeDuringUpload(t, h, tokens[role], route, raw, headers, revoke(role))
			writeLeasePolicy(t, path, original)
			if after := s.read(); after.head != before.head || after.sequence != before.sequence || len(after.Artifacts) != len(before.Artifacts) ||
				!reflect.DeepEqual(after.assignments, before.assignments) || !reflect.DeepEqual(after.runs, before.runs) || !reflect.DeepEqual(queue, s.viewChecks()) {
				t.Fatalf("failed lease changed state for %s", route)
			}
		}
		var upload bytes.Buffer
		form := multipart.NewWriter(&upload)
		file := testSamples(t)[1]
		part, err := form.CreateFormFile("reports", file.Filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = part.Write(file.Raw); err != nil {
			t.Fatal(err)
		}
		if err = form.Close(); err != nil {
			t.Fatal(err)
		}
		check("operator", "/api/reports", upload.Bytes(), map[string]string{"Content-Type": form.FormDataContentType()})
		raw := `{"action":"change","request_id":"event-lease"}`
		check("operator", "/api/checks", []byte(raw), map[string]string{"X-CatchClaw-Grant": "1"})
		if v, err := s.checks.View(); err != nil || v.Round != 0 || len(v.Events) > 0 {
			t.Fatal("queue engine retained rejected command")
		}
		if res := postedCheck(h, tokens["operator"], "/api/checks", raw); res.Code != 200 || s.viewChecks().Round != 1 {
			t.Fatal("rejected dispatch consumed the request ID")
		}
		id := subjectID(t, s, "support-mcp")
		route := "/api/cases/" + id
		material := protectedRequest(h, tokens["reviewer"], "GET", route+"/material", "")
		if material.Code != 200 {
			t.Fatal(material.Code)
		}
		check("reviewer", route+"/verify/upload", material.Body.Bytes(), nil)
		cmd, _ := json.Marshal(assignmentCommand{Action: "assign", Assignee: "local-operator", Due: time.Now().UTC().Add(time.Hour), Reference: "OPS-7"})
		check("operator", route+"/handoff", cmd, nil)
		if res := protectedRequest(h, tokens["operator"], "POST", route+"/handoff", string(cmd)); res.Code != 200 {
			t.Fatal(res.Code)
		}
		ack := `{"version":1,"action":"acknowledge","reference":"OPS-8"}`
		check("operator", route+"/handoff", []byte(ack), nil)
		if s.read().assignments[id].Status != "assigned" {
			t.Fatal("personal acknowledgment escaped revocation")
		}
		if res := protectedRequest(h, tokens["operator"], "POST", route+"/handoff", ack); res.Code != 200 {
			t.Fatal(res.Code)
		}
		if res := protectedRequest(h, tokens["reviewer"], "POST", route+"/verify/upload", material.Body.String()); res.Code != 200 {
			t.Fatal(res.Code)
		}
		current := s.read()
		if len(current.runs[id]) != 1 || len(current.history[id]) != 2 || current.sequence != 5 {
			t.Fatal("unexpected history after valid retries", current.sequence)
		}
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
		if dir != "" {
			again, err := newSession(dir, path)
			if err != nil {
				t.Fatal(err)
			}
			if again.read().head != current.head || again.viewChecks().Round != 1 || len(again.read().runs[id]) != 1 {
				t.Fatal("rejected operation reappeared at restart")
			}
			if err := again.close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestRefundComparisonLease(t *testing.T) {
	path, tokens := makePolicy(t)
	p := leasePolicy(t, path)
	input, err := refundreview.Evaluate(refundreview.Sample())
	if err != nil {
		t.Fatal(err)
	}
	p.Scope = boundary{input.TenantID, input.Region, input.Scope.Environment}
	writeLeasePolicy(t, path, p)
	s, err := newSession(t.TempDir(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if res := protectedRequest(h, tokens["operator"], "POST", "/api/sample", ""); res.Code != 200 {
		t.Fatal(res.Code)
	}
	id := subjectID(t, s, "T-17")
	route := "/api/cases/" + id + "/refund/upload"
	for i := 0; i < 2; i++ {
		before := s.read()
		changeDuringUpload(t, h, tokens["reviewer"], route, refundreview.Sample(), nil, func() {
			current := leasePolicy(t, path)
			current.Users[2].Revoked = true
			writeLeasePolicy(t, path, current)
		})
		if w := s.read(); w.head != before.head || len(w.refunds[id]) != i {
			t.Fatal("invalid refund history")
		}
		writeLeasePolicy(t, path, p)
		if res := protectedRequest(h, tokens["reviewer"], "POST", route, string(refundreview.Sample())); res.Code != 200 || len(s.read().refunds[id]) != 1 {
			t.Fatal("comparison retry failed")
		}
	}
}

func TestLeaseResponseAndRequestLifetime(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	p := leasedActor(t, s, tokens["operator"])
	for _, value := range []any{p, logChange(p, "import", "", "")} {
		raw, err := json.Marshal(value)
		if err != nil || bytes.Contains(raw, []byte(p.lease.digest)) || bytes.Contains(raw, []byte(tokens["operator"])) {
			t.Fatal("lease reached serialization")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequestWithContext(ctx, "GET", "http://"+localHost+"/api/cases", nil)
	req.Header.Set("Authorization", "Bearer "+tokens["operator"])
	stale, ok := s.access.authenticate(req)
	cancel()
	if !ok || s.access.current(stale) {
		t.Fatal("canceled request remained valid")
	}
	stale = leasedActor(t, s, tokens["operator"])
	stale.lease.expires = time.Now().Add(-time.Second)
	if s.access.current(stale) {
		t.Fatal("a renewed policy extended an old request")
	}
	if err := s.auditRead(principal{Name: p.Name, Role: p.Role}, "original", "r1"); err == nil {
		t.Fatal("name and role granted authority")
	}
	h := s.guard(evidenceAccess, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="synthetic.json"`)
		w.Header().Set("Content-Length", "20")
		policy := leasePolicy(t, path)
		policy.Users[1].Revoked = true
		writeLeasePolicy(t, path, policy)
		if err := s.auditRead(actor(r), "original", "r1"); err == nil {
			t.Fatal("stale read journaled")
		}
		_, _ = w.Write([]byte("private"))
		_, _ = w.Write([]byte("attachment"))
	})
	res := protectedRequest(h, tokens["operator"], "GET", "/api/reports/r1", "")
	if res.Code != 401 || res.Header().Get("Content-Disposition") != "" || res.Header().Get("Content-Length") != "" ||
		strings.Contains(res.Body.String(), "private") || strings.Contains(res.Body.String(), "attachment") || s.read().sequence != 0 {
		t.Fatal("download crossed the authorization boundary")
	}
}

func TestScheduledLeaseRequiresSessionGrantAndLiveOperator(t *testing.T) {
	path, tokens := makePolicy(t)
	original := leasePolicy(t, path)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	other, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	h := s.handler(localHost)
	enable := func() {
		res := postedCheck(h, tokens["operator"], "/api/checks", `{"action":"enable","interval_seconds":60}`)
		if res.Code != 200 {
			t.Fatal(res.Code)
		}
	}
	enable()
	prior := s.timerPrincipal()
	forged := principal{Name: prior.Name, Role: prior.Role}
	before := s.viewChecks()
	for _, actor := range []principal{forged, other.timerPrincipal(), leasedActor(t, s, tokens["admin"])} {
		if s.advance(nil, before.NextAt, actor, "") == nil || s.viewChecks().Round != before.Round {
			t.Fatal("invalid service identity ran scheduled work")
		}
	}
	if s.auditRead(prior, "original", "r1") == nil {
		t.Fatal("timer lease authorized a personal action")
	}
	policy := leasePolicy(t, path)
	policy.Users[0].Revoked = true
	policy.Users[1].Revoked = true
	writeLeasePolicy(t, path, policy)
	s.pulse(before.NextAt)
	if !s.viewChecks().ScheduleError || s.viewChecks().Round != before.Round {
		t.Fatal("scheduler ran with no active operator")
	}
	policy = leasePolicy(t, path)
	policy.Users[1].Revoked = false
	policy.Scope.Region = "another-region"
	writeLeasePolicy(t, path, policy)
	if s.advance(nil, before.NextAt, prior, "") == nil {
		t.Fatal("scheduler crossed its tenant boundary")
	}
	writeLeasePolicy(t, path, original)
	s.pulse(before.NextAt)
	if s.viewChecks().Round != before.Round+1 || s.viewChecks().ScheduleError {
		t.Fatal("active scoped timer failed")
	}
	for _, cmd := range []string{`{"action":"revoke"}`, `{"action":"resume"}`} {
		if res := postedCheck(h, tokens["admin"], "/api/checks", cmd); res.Code != 200 {
			t.Fatal(res.Code)
		}
	}
	enable()
	next := s.viewChecks()
	if s.advance(nil, next.NextAt, prior, "") == nil || s.viewChecks().Round != next.Round {
		t.Fatal("old service grant ran a new round")
	}
	s.pulse(next.NextAt)
	if s.viewChecks().Round != next.Round+1 {
		t.Fatal("current scheduler lease blocked")
	}
}
