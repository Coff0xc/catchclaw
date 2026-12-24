package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
)

func TestCRMPublishedAndIsolatedComparisons(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	const path = "/api/analysis/crm"
	res := request(h, "POST", path+"/sample")
	if res.Code != 200 {
		t.Fatal(res.Body)
	}
	start := s.read()
	expected := start.analyses["crm"].report.(crmreview.Report)
	if !expected.ReadOnly || expected.Approval.State != "accepted" || !expected.CloseRecommended || len(expected.Checks) != 12 {
		t.Fatal("readback")
	}
	for _, ex := range []struct{ scenario, decision string }{
		{"recurrence", "reopened"}, {"recovery", "ready_to_close"}, {"partial-fix", "failed"}, {"missing-evidence", "needs_evidence"},
		{"self-review", "needs_evidence"}, {"version-mismatch", "needs_evidence"}, {"business-regression", "failed"},
		{"missing-approval", "needs_evidence"}, {"wrong-plan", "needs_evidence"}, {"revoked-authority", "needs_evidence"},
		{"self-approval", "needs_evidence"}, {"late-approval", "needs_evidence"}, {"withdrawn-approval", "needs_evidence"},
	} {
		res = request(h, "GET", path+"/compare/"+ex.scenario)
		var view struct {
			Scenario string           `json:"scenario"`
			Report   crmreview.Report `json:"report"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &view) != nil || view.Scenario != ex.scenario || view.Report.Decision != ex.decision ||
			view.Report.CloseRecommended != (ex.scenario == "recovery") || start.head != s.read().head {
			t.Fatalf("%s %d %s", ex.scenario, res.Code, view.Report.Decision)
		}
	}
	if request(h, "GET", path+"/compare/other").Code != 404 || request(h, "GET", "/api/analysis/catalog/compare/recovery").Code != 404 {
		t.Fatal("unknown exercise accepted")
	}
	current := start.analyses["crm"]
	newer, err := crmreview.Scenario("recurrence")
	if err != nil {
		t.Fatal(err)
	}
	if updateAnalysis(h, "crm", current.digest, newer).Code != 200 {
		t.Fatal("newer observation refused")
	}
	if updateAnalysis(h, "crm", s.read().analyses["crm"].digest, crmreview.Sample()).Code != 409 {
		t.Fatal("published evidence rolled back")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	again, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	if again.read().analyses["crm"].report.(crmreview.Report).Decision != "reopened" {
		t.Fatal("lost recurrence")
	}
	var buf bytes.Buffer
	if err := Run([]string{"--analyze", "crm", "--input", "../crmreview/sample.json"}, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(expected)
	if err != nil || !bytes.Equal(bytes.TrimSpace(buf.Bytes()), raw) {
		t.Fatal("native report differs")
	}
}

func TestAnalysesGateExamplesAndExercisesByScope(t *testing.T) {
	p, tokens := makePolicy(t)
	s, err := newSession("", p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	req := func(path string) *httptest.ResponseRecorder {
		return protectedRequest(h, tokens["operator"], "GET", "/api/analysis/"+path, "")
	}
	for _, path := range []string{"catalog/sample", "delegation/sample", "portable/sample", "sharing/sample"} {
		if req(path).Code != http.StatusOK {
			t.Fatal(path)
		}
	}
	if !bytes.Contains(req("crm").Body.Bytes(), []byte(`"template_unavailable":true`)) || req("crm/sample").Code != 403 || req("crm/compare/recovery").Code != 403 ||
		protectedRequest(h, tokens["operator"], "POST", "/api/analysis/crm/sample", "").Code != 403 {
		t.Fatal("out-of-scope example")
	}
	if protectedRequest(h, tokens["viewer"], "GET", "/api/analysis/crm/compare/recovery", "").Code != 403 {
		t.Fatal("unauthorized exercise")
	}
}

func TestCRMOldWorkspaceReviewRequiresApprovalAfterRestart(t *testing.T) {
	var legacy map[string]json.RawMessage
	if err := json.Unmarshal(crmreview.Sample(), &legacy); err != nil {
		t.Fatal(err)
	}
	delete(legacy, "approval_authority")
	delete(legacy, "change_approval")
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	first, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	res := updateAnalysis(first.handler(localHost), "crm", "", raw)
	if err := first.close(); err != nil {
		t.Fatal(err)
	}
	if res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}

	next, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer next.close()
	stored := next.read().analyses["crm"]
	pending := stored.report.(crmreview.Report)
	if pending.Decision != "needs_evidence" || pending.CloseRecommended ||
		pending.Approval.State != "pending" || pending.Approval.Reason != "approval_missing" ||
		pending.Verification.Decision != "ready_to_close" {
		t.Fatalf("missing approval after recovery: %s / %s / %s", pending.Decision, pending.Approval.Reason, pending.Verification.Decision)
	}
	h := next.handler(localHost)
	if updateAnalysis(h, "crm", stored.digest, crmreview.Sample()).Code != http.StatusOK {
		t.Fatal("independently approved evidence rejected")
	}
	current := next.read().analyses["crm"].report.(crmreview.Report)
	if !current.CloseRecommended || current.Approval.State != "accepted" {
		t.Fatal("approval missing after update")
	}
	before, err := json.Marshal(pending.Verification)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(current.Verification)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("approval changed native verification")
	}
	if updateAnalysis(h, "crm", stored.digest, raw).Code != http.StatusConflict {
		t.Fatal("stale form replaced approved review")
	}
}
