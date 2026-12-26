package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const draftEndpoint = "/api/analysis/crm/drafts"

func draftAccess(t *testing.T) (string, map[string]string) {
	t.Helper()
	policy, tokens := makePolicy(t)
	p := leasePolicy(t, policy)
	p.Scope = templateScope(crmreview.Sample())
	writeLeasePolicy(t, policy, p)
	return policy, tokens
}

func chooseBody(t *testing.T, v draftView, row, choice string) string {
	t.Helper()
	b, err := json.Marshal(draftCommand{v.Revision, v.Report.ID, row, choice})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func decodeDraft(t *testing.T, r *httptest.ResponseRecorder) draftView {
	t.Helper()
	var v draftView
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &v) != nil || !v.Report.ReadOnly || !auditHash(v.Report.ID) {
		t.Fatalf("invalid response %d %.140s", r.Code, r.Body)
	}
	return v
}

func TestCRMDraftEvidenceAndLocalChoices(t *testing.T) {
	dir := t.TempDir()
	policy, tokens := draftAccess(t)
	s, err := newSession(dir, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	h := s.handler(localHost)
	call := func(role, method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		res := protectedRequest(h, tokens[role], method, path, body)
		if res.Code != status {
			t.Fatalf("%s %s %d expected %d %.140s", role, path, res.Code, status, res.Body)
		}
		return res
	}
	get := func() draftView { t.Helper(); return decodeDraft(t, call("operator", "GET", draftEndpoint, "", 200)) }
	call("operator", "GET", draftEndpoint, "", 409)
	call("operator", "POST", "/api/analysis/crm/sample", "", 200)
	baseline := call("operator", "GET", "/api/analysis/crm", "", 200).Body.Bytes()
	start := s.read()
	v := get()
	if s.read().head != start.head || len(v.History) != 0 || !auditHash(v.Source) || v.Input != start.analyses["crm"].digest ||
		len(v.Report.Rows) != 13 || v.Report.Score.Total != 13 || v.Report.Score.Paired >= v.Report.Score.Total || v.Report.Score.Fallback == 0 {
		t.Fatalf("missing frozen comparison %+v", v.Report.Score)
	}
	direct, err := remediation.EvaluateDrafts(t.Context(), crmDraftSource)
	if err != nil || v.Report.ID != direct.ID || !reflect.DeepEqual(v.Report.Score, direct.Score) {
		t.Fatal("API differs from offline calculation")
	}
	var allowed, blocked string
	matches := 0
	for _, row := range v.Report.Rows {
		if row.SourceDigest == v.Source {
			matches++
		}
		if row.Fallback {
			blocked = row.ID
		} else {
			allowed = row.ID
		}
	}
	if allowed == "" || blocked == "" || matches == 0 || matches == len(v.Report.Rows) {
		t.Fatal("inputs were not separated")
	}
	body := chooseBody(t, v, allowed, "suggestion")
	for _, role := range []string{"reviewer", "viewer"} {
		call(role, "GET", draftEndpoint, "", 403)
		call(role, "POST", draftEndpoint, body, 403)
	}
	call("", "POST", draftEndpoint, body, 401)
	for _, bad := range []string{"{}", body + body, strings.Repeat("x", 1030), strings.Replace(body, "revision", "Revision", 1),
		strings.Replace(body, "}", `,"expected":"candidate"}`, 1), chooseBody(t, v, "absent", "baseline"),
		chooseBody(t, v, blocked, "suggestion"), chooseBody(t, v, allowed, "approve")} {
		call("operator", "POST", draftEndpoint, bad, 400)
	}
	wrong := strings.Replace(body, v.Report.ID, evidence.HashBytes([]byte("another report")), 1)
	call("operator", "POST", draftEndpoint, wrong, 409)
	if s.read().head != start.head {
		t.Fatal("rejection changed the workspace")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			res := protectedRequest(h, tokens["operator"], "POST", draftEndpoint, body)
			if res.Code != 200 {
				t.Errorf("concurrent retry %d", res.Code)
			}
		})
	}
	wg.Wait()
	v2 := get()
	expected, err := direct.Choose(allowed, "suggestion")
	if err != nil || len(v2.History) != 1 || v2.Revision == v.Revision || v2.History[0].Receipt != expected.ID ||
		v2.History[0].Basis != expected.BasisRef || s.read().sequence != start.sequence+1 || len(start.drafts.entries) != 0 {
		t.Fatal("expected one independent preference receipt")
	}
	admin := decodeDraft(t, call("admin", "GET", draftEndpoint, "", 200))
	if admin.Revision == v2.Revision || len(admin.History) != 0 {
		t.Fatal("another operator inherited a choice")
	}
	call("admin", "POST", draftEndpoint, body, 409)
	call("operator", "POST", draftEndpoint, chooseBody(t, v, allowed, "baseline"), 409)
	v3 := decodeDraft(t, call("operator", "POST", draftEndpoint, chooseBody(t, v2, allowed, "dismiss"), 200))
	v4 := decodeDraft(t, call("operator", "POST", draftEndpoint, chooseBody(t, v3, blocked, "baseline"), 200))
	if len(v4.History) != 3 || v4.History[0].Choice != "baseline" || v4.History[1].Choice != "dismiss" || v4.History[2].Choice != "suggestion" ||
		v4.Report.ID != v.Report.ID || v4.Report.Score != v.Report.Score {
		t.Fatal("unreliable preference history")
	}
	call("operator", "POST", draftEndpoint, body, 409)
	if err = s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, policy)
	if err != nil {
		t.Fatal(err)
	}
	h = s.handler(localHost)
	if !reflect.DeepEqual(get(), v4) || !bytes.Equal(baseline, call("operator", "GET", "/api/analysis/crm", "", 200).Body.Bytes()) ||
		len(s.read().Cases) != 0 || len(s.read().assignments) != 0 {
		t.Fatal("choice changed native verification, approval or case evidence")
	}
	auth := leasePolicy(t, policy)
	for i, u := range auth.Users {
		if u.Name == "local-operator" {
			auth.Users[i].Revoked = true
		}
	}
	writeLeasePolicy(t, policy, auth)
	call("operator", "POST", draftEndpoint, chooseBody(t, v4, allowed, "baseline"), 401)
}

func TestCRMDraftCannotCrossPublicationOrTenant(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if res := request(h, "POST", "/api/analysis/crm/sample"); res.Code != 200 {
		t.Fatal(res.Body)
	}
	v := decodeDraft(t, request(h, "GET", draftEndpoint))
	before := s.read()
	stale := chooseBody(t, v, v.Report.Rows[0].ID, "baseline")
	load := func(raw []byte) {
		t.Helper()
		m := modules["crm"]
		snapshot := s.read()
		a, err := m.evaluate(raw, snapshot)
		if err != nil || a.bindInput(m, raw) != nil {
			t.Fatalf("sample error %v", err)
		}
		if _, err = s.saveAnalysis("crm", m, snapshot, a, principal{Name: "local", Role: "admin"}); err != nil {
			t.Fatal(err)
		}
	}
	var input map[string]json.RawMessage
	if json.Unmarshal(crmreview.Sample(), &input) != nil {
		t.Fatal("sample")
	}
	delete(input, "approval_authority")
	delete(input, "change_approval")
	other, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	load(other)
	if got := request(h, "GET", draftEndpoint); got.Code != 409 {
		t.Fatalf("nonmatching report %d", got.Code)
	}
	load(crmreview.Sample())
	fresh := decodeDraft(t, request(h, "GET", draftEndpoint))
	if fresh.Revision == v.Revision || fresh.Input != v.Input {
		t.Fatal("an old input resumed a prior revision")
	}
	if got := protectedRequest(h, "", "POST", draftEndpoint, stale); got.Code != 409 {
		t.Fatalf("stale action status %d", got.Code)
	}
	if got := request(before.Handler(localHost), "GET", draftEndpoint); got.Code == 200 {
		t.Fatal("manifest accepted preference")
	}
	wrong, keys := makePolicy(t)
	otherSession, err := newSession("", wrong)
	if err != nil {
		t.Fatal(err)
	}
	defer otherSession.close()
	if got := protectedRequest(otherSession.handler(localHost), keys["operator"], "POST", "/api/analysis/crm/sample", ""); got.Code != http.StatusForbidden {
		t.Fatal("other tenant loaded CRM")
	}
	if got := protectedRequest(otherSession.handler(localHost), keys["operator"], "GET", draftEndpoint, ""); got.Code == http.StatusOK {
		t.Fatal("other tenant viewed drafts")
	}
}
