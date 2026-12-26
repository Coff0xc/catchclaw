package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

const tenantChange = `{"action":"change","request_id":"refresh-202"}`

// Each fixture has a separate ephemeral loopback issuer, trust root, policy,
// directory, admin secret and database. Account names and region overlap.
type tenantSite struct {
	*identityFixture
	h                              http.Handler
	loginTokens                    map[string]string
	tenant, caseID, route, pending string
	review, catalogInput, original []byte
}

func newTenantSite(t *testing.T, tenant string) *tenantSite {
	t.Helper()
	f := newIdentityFixture(t)
	site := &tenantSite{identityFixture: f, tenant: tenant}
	if tenant != f.cfg.Scope.TenantID {
		f.close(t)
		// Give the second fixture a new, empty store. Its policy was
		// generated separately and has never held the first site's keys.
		policy := leasePolicy(t, f.policy)
		policy.Scope.TenantID = tenant
		f.cfg.Scope = identity.Scope(policy.Scope)
		f.dir.Scope = f.cfg.Scope
		writeLeasePolicy(t, f.policy, policy)
		writeIdentity(t, filepath.Join(filepath.Dir(f.policy), policy.Identity), f.cfg)
		f.writeDirectory(t)
		f.source = filepath.Join(f.root, "independent")
		site.open(t, f.source)
	} else {
		site.signIn(t)
	}
	return site
}

func (s *tenantSite) open(t *testing.T, dir string) {
	t.Helper()
	current, err := newSession(dir, s.policy)
	if err != nil {
		t.Fatal(err)
	}
	s.s = current
	cfg := filepath.Join(filepath.Dir(s.policy), leasePolicy(t, s.policy).Identity)
	s.s.access.directory, err = identity.OpenWithRoots(cfg, s.cfg.Scope, s.roots)
	if err != nil {
		t.Fatal(err)
	}
	s.signIn(t)
}

func (s *tenantSite) signIn(t *testing.T) {
	t.Helper()
	s.h = s.s.handler(localHost)
	s.loginTokens = map[string]string{}
	for _, role := range []string{"admin", "operator", "reviewer", "viewer"} {
		s.loginTokens[role] = s.login(t, role)
	}
}

func (s *tenantSite) offline(action, source, target, digest string) []string {
	return flagRecovery(s.args(action, source, target, digest), "--tenant", s.tenant)
}

func tenantRequest(method, path, token string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, "http://"+localHost+path, body)
	req.Header.Set("Authorization", "Bearer "+token)
	if method == "POST" {
		req.Header.Set("Origin", "http://"+localHost)
		req.Header.Set("X-CatchClaw-Session", "synthetic")
	}
	return req
}

func (s *tenantSite) call(t *testing.T, method, path, role string, body []byte, want int, headers ...string) []byte {
	t.Helper()
	token := s.loginTokens[role]
	if token == "" {
		t.Fatal("unknown local role")
	}
	req := tenantRequest(method, path, token, bytes.NewReader(body))
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res := httptest.NewRecorder()
	s.h.ServeHTTP(res, req)
	if res.Code != want {
		t.Fatalf("tenant %s %s %s returned %d, want %d", s.tenant, method, path, res.Code, want)
	}
	return res.Body.Bytes()
}

func reportForm(t *testing.T, raw []byte) ([]byte, string) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("reports", "ingress.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return body.Bytes(), writer.FormDataContentType()
}

// The embedded driver is not authorized for tenant B. Build a separate
// four-source policy for B and recompute the synthetic observations using
// the kernel. No serialized finding, grant, decision or digest is relabeled.
func (s *tenantSite) importOther(t *testing.T) {
	t.Helper()
	raw, err := material.ReadFile("material/perimeter.json")
	if err != nil {
		t.Fatal(err)
	}
	var sample struct {
		Exports []json.RawMessage  `json:"exports"`
		Changes []perimeter.Change `json:"changes"`
	}
	if json.Unmarshal(raw, &sample) != nil || len(sample.Changes) != 2 {
		t.Fatal("missing synthetic observations")
	}
	scope := ingest.Scope{Connector: "public-ingress", Environment: s.cfg.Scope.Environment}
	policy := ingest.Policy{Schema: ingest.PolicySchema, TenantID: s.tenant, Region: s.cfg.Scope.Region, Purpose: "risk_assessment", DataClass: "synthetic", OutputDir: "unused",
		Sources: []ingest.Source{
			{ID: "assets", Schema: ingest.IngressAssetsSchema, Scope: scope, AuthorityRef: "other-inventory"},
			{ID: "gateway", Schema: ingest.IngressGatewaySchema, Scope: scope, AuthorityRef: "other-gateway"},
			{ID: "external", Schema: ingest.IngressObserverSchema, Scope: scope, AuthorityRef: "other-observer"},
			{ID: "business", Schema: ingest.IngressCanarySchema, Scope: scope, AuthorityRef: "other-results"},
		}}
	for i, b := range sample.Exports {
		export := parseAudit[map[string]json.RawMessage](t, b)
		export["tenant_id"] = auditBytes(t, s.tenant)
		sample.Exports[i] = auditBytes(t, export)
	}
	change := sample.Changes[1]
	if change.EndpointID != "support-mcp" {
		t.Fatal("unexpected synthetic endpoint")
	}
	change.TenantID = s.tenant
	before := time.Date(2026, 12, 20, 12, 1, 0, 0, time.UTC)
	in := reviewInput{Schema: reviewSchema, Policy: auditBytes(t, policy), Exports: sample.Exports, Change: auditBytes(t, change),
		BeforeAt: before, At: before.Add(20 * time.Minute), FollowAt: before.Add(30 * time.Minute), MaxAgeMS: (24 * time.Hour).Milliseconds()}
	var subject Case
	subject.Scope = scoped(s.tenant, policy.Region, scope)
	p, batches, err := in.normalize(&subject)
	if err != nil {
		t.Fatal(err)
	}
	r, err := perimeter.Discover(perimeter.Query{Query: inventory.Query{TenantID: s.tenant, Region: policy.Region, Scope: scope, At: before}, MaxAge: 24 * time.Hour}, p, batches)
	if err != nil {
		t.Fatal(err)
	}
	s.review = auditBytes(t, in)
	data, media := reportForm(t, auditBytes(t, r))
	s.call(t, "POST", "/api/reports", "operator", data, 200, "Content-Type", media)
}

func (s *tenantSite) assign(t *testing.T, id string) {
	t.Helper()
	cmd := assignmentCommand{Action: "assign", Assignee: "local-operator", Due: time.Now().UTC().Add(time.Hour), Reference: "task-" + s.tenant}
	s.call(t, "POST", "/api/cases/"+id+"/handoff", "admin", auditBytes(t, cmd), 200)
}

func (s *tenantSite) seed(t *testing.T) {
	t.Helper()
	if s.s.checks != nil {
		for _, command := range []string{tenantChange, `{"action":"enable","interval_seconds":3600}`, `{"action":"pause","reason":"offline-recovery"}`} {
			res := postedCheck(s.h, s.loginTokens["operator"], "/api/checks", command)
			if res.Code != 200 {
				t.Fatalf("dispatch fixture HTTP %d", res.Code)
			}
		}
		checks := s.s.viewChecks()
		if checks.Round != 1 || checks.Enabled || checks.Coverage.Pending != 1 || len(checks.Links) != 5 {
			t.Fatal("expected a frozen pending check")
		}
	} else {
		s.importOther(t)
		s.call(t, "GET", "/api/checks", "admin", nil, 404)
		s.call(t, "GET", "/api/analysis/catalog/sample", "operator", nil, 403)
	}
	s.caseID = subjectID(t, s.s, "support-mcp")
	s.pending = subjectID(t, s.s, "agent-admin")
	s.route = "/api/cases/" + s.caseID
	s.original = s.call(t, "GET", "/api/reports/r1", "operator", nil, 200)
	if !bytes.Contains(s.original, []byte(s.tenant)) || len(s.s.read().Cases) != 5 {
		t.Fatal("missing scoped source")
	}
	if s.s.checks != nil {
		s.review = s.call(t, "GET", s.route+"/material", "reviewer", nil, 200)
	} else {
		s.call(t, "GET", s.route+"/material", "reviewer", nil, 404)
	}
	s.call(t, "POST", s.route+"/verify/upload", "reviewer", s.review, 200)
	cat := parseAudit[catalog.Input](t, catalog.Sample())
	cat.TenantID = s.tenant
	for i := range cat.Batches {
		cat.Batches[i].TenantID = s.tenant
	}
	s.catalogInput = auditBytes(t, cat)
	s.call(t, "POST", "/api/analysis/catalog/upload", "operator", s.catalogInput, 200)
	s.assign(t, s.caseID)
	s.assign(t, s.pending)
	d := parseAudit[caseView](t, s.call(t, "GET", s.route, "operator", nil, 200))
	if d.ID != s.caseID || d.Scope.TenantID != s.tenant || len(d.Assets) != 1 || d.Assets[0].AssetID != "support-mcp" ||
		d.Assets[0].CaseID != s.caseID || len(d.Runs) != 1 || len(d.Handoffs) != 1 || len(d.Events) != 2 {
		t.Fatal("missing scoped link, history or assignment", s.tenant)
	}
	if s.s.read().assignments[s.pending].Status != "assigned" {
		t.Fatal("pending task missing")
	}
}

func (s *tenantSite) audit() *auditFixture {
	return &auditFixture{s: s.s, h: s.h, tokens: s.loginTokens}
}

func (s *tenantSite) assertForeignDenied(t *testing.T, other *tenantSite) {
	t.Helper()
	before := s.s.read()
	for _, path := range []string{"/api/home", "/api/cases", s.route, "/api/analysis/catalog", "/api/reports/r1", "/api/priority/template", s.route + "/brief", "/api/audit", auditRoute} {
		res := protectedRequest(s.h, other.loginTokens["admin"], "GET", path, "")
		if res.Code != 401 || res.Header().Get("Content-Disposition") != "" || !strings.Contains(res.Body.String(), "a current local access token is required") {
			t.Fatalf("foreign session accepted for %s", path)
		}
	}
	s.call(t, "GET", other.route, "operator", nil, 404)
	s.call(t, "GET", other.route+"/brief", "operator", nil, 404)
	s.call(t, "POST", other.route+"/read", "viewer", []byte(`{"revision":1}`), 404)
	s.call(t, "GET", "/api/reports/r1", "viewer", nil, 403)
	s.call(t, "GET", "/api/priority/template", "viewer", nil, 403)
	s.call(t, "GET", auditRoute, "operator", nil, 403)
	s.call(t, "POST", s.route+"/verify/upload", "reviewer", other.review, 400)
	s.call(t, "POST", "/api/analysis/catalog/upload", "operator", other.catalogInput, 403, "X-CatchClaw-Revision", before.analyses["catalog"].digest)
	raw, media := reportForm(t, other.original)
	s.call(t, "POST", "/api/reports", "operator", raw, 400, "Content-Type", media)
	if s.s.read().head != before.head {
		t.Fatal("rejected foreign operation changed the journal")
	}
	for _, path := range []string{"/api/home", s.route, "/api/analysis/catalog", "/api/priority/template", "/api/audit"} {
		body := s.call(t, "GET", path, "admin", nil, 200)
		if bytes.Contains(body, []byte(other.tenant)) || bytes.Contains(body, []byte(other.caseID)) || bytes.Contains(body, []byte(other.pending)) {
			t.Fatalf("foreign scope in %s", path)
		}
	}
}
