package workbench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/refundreview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func timelineCase(t *testing.T, h http.Handler, id, token string) caseView {
	t.Helper()
	req := httptest.NewRequest("GET", "http://"+localHost+"/api/cases/"+id, nil)
	req.Header.Set("X-CatchClaw-Refund", "timeline")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var view caseView
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &view) != nil || view.Case == nil || view.ID != id {
		t.Fatal("unable to read current case", rec.Code)
	}
	return view
}

func timelineKey(t *testing.T, c caseView) string {
	t.Helper()
	ref := c.RefundTimeline
	if ref == nil || c.Events[0].Artifact != ref.Artifact || !evidence.IsHash(ref.Revision) || !evidence.IsHash(ref.OriginalDigest) {
		t.Fatal("missing current timeline binding")
	}
	raw, err := json.Marshal(ref)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestRefundTimelineReadPreservesOriginalAndHistory(t *testing.T) {
	dir := t.TempDir()
	s, h := scaleOpen(t, dir, "")
	defer func() { _ = s.close() }()
	if request(h, "POST", "/api/sample").Code != 200 {
		t.Fatal("sample")
	}
	id := subjectID(t, s, "T-17")
	base := "/api/cases/" + id
	path := base + "/refund-timeline"
	if getCase(t, h, id).RefundTimeline != nil || timelineCase(t, h, subjectID(t, s, "support-mcp"), "").RefundTimeline != nil {
		t.Fatal("unexpected opt-in or case")
	}
	view := timelineCase(t, h, id, "")
	body := timelineKey(t, view)
	if result := protectedRequest(h, "", "POST", base+"/refund/late-revocation", ""); result.Code != 200 {
		t.Fatal("comparison failed", result.Code)
	}
	before := s.read()
	legacy := request(h, "GET", base).Body.String()
	r := protectedRequest(h, "", "POST", path, body)
	var projection struct {
		CaseID   string `json:"case_id"`
		Artifact string `json:"artifact"`
		Revision string `json:"revision"`
		refundreview.Timeline
	}
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &projection) != nil || projection.CaseID != id ||
		projection.Artifact != view.Events[0].Artifact || projection.Revision != view.RefundTimeline.Revision ||
		projection.OriginalDigest != view.RefundTimeline.OriginalDigest || len(projection.Original) != 4 || len(projection.Control) != 4 {
		t.Fatal("incomplete timeline", r.Code)
	}
	for _, window := range append(projection.Original, projection.Control...) {
		if !window.FullReplay || window.Citations == 0 {
			t.Fatal("unchecked evidence")
		}
	}
	if v := projection.Control; v[0].Decision != "satisfied" || v[1].Decision != "unknown" || v[2].Decision != "satisfied" ||
		v[3].Decision != "violated" || *v[3].GrossMinor != 10000 || *projection.Original[3].GrossMinor != 12000 ||
		*projection.Original[3].ExcessMinor != 2000 || projection.Original[1].GrossMinor != nil {
		t.Fatal("combined separate ledgers or inferred an incomplete total")
	}
	after := s.read()
	if after.sequence != before.sequence+1 || after.audit[len(after.audit)-1].Action != "refund-report" ||
		after.audit[len(after.audit)-1].Target != id || len(after.refunds[id]) != 1 || request(h, "GET", base).Body.String() != legacy ||
		len(after.Artifacts) != len(before.Artifacts) || after.inbox.last != before.inbox.last {
		t.Fatal("reading changed the case or did not record exactly one read")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, h = scaleOpen(t, dir, "")
	if timelineKey(t, timelineCase(t, h, id, "")) != body || request(h, "GET", base).Body.String() != legacy ||
		!bytes.Equal(protectedRequest(h, "", "POST", path, body).Body.Bytes(), r.Body.Bytes()) {
		t.Fatal("history changed after restore")
	}
	w, err := Load("sample")
	if err != nil {
		t.Fatal(err)
	}
	static := w.Handler(localHost)
	if timelineCase(t, static, id, "").RefundTimeline != nil || protectedRequest(static, "", "POST", path, body).Code < 400 {
		t.Fatal("timeline enabled on a static manifest")
	}
}

func TestRefundTimelineRequiresExactUncontestedOriginal(t *testing.T) {
	s, h := scaleOpen(t, "", "")
	defer s.close()
	source, err := refundreview.Scenario("within-limit")
	if err != nil {
		t.Fatal(err)
	}
	report, err := refundreview.Evaluate(source)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	// Same task, scope and cutoffs. A different native report must
	// neither qualify on its own nor be selected by tie breaker.
	if request(h, "POST", "/api/reports", Artifact{Filename: "alternative.json", Raw: raw}).Code != 200 {
		t.Fatal("unable to load alternative")
	}
	id := subjectID(t, s, "T-17")
	if c := timelineCase(t, h, id, ""); c.RefundTimeline != nil || !hasRefundSample(c.Case) {
		t.Fatal("a shared subject was enough to replay the original")
	}
	if request(h, "POST", "/api/sample").Code != 200 {
		t.Fatal("sample")
	}
	if c := timelineCase(t, h, id, ""); c.RefundTimeline != nil || !c.Lifecycle.Conflict {
		t.Fatal("conflicting reports eligible", c.Lifecycle.Conflict)
	}
}

func TestRefundTimelineCancellationReleasesReader(t *testing.T) {
	s, h := scaleOpen(t, "", "")
	defer s.close()
	if request(h, "POST", "/api/sample").Code != 200 {
		t.Fatal("sample")
	}
	id := subjectID(t, s, "T-17")
	view := timelineCase(t, h, id, "")
	body := timelineKey(t, view)
	path := "/api/cases/" + id + "/refund-timeline"
	before := s.read().sequence
	hook := http.NewServeMux()
	hook.HandleFunc("POST /api/cases/{id}/refund-timeline", s.guard(verify, func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		s.showRefundTimeline(w, r.WithContext(ctx), func(context.Context) (refundreview.Timeline, error) {
			cancel()
			return refundreview.Timeline{OriginalDigest: view.RefundTimeline.OriginalDigest}, nil
		})
	}))
	if r := protectedRequest(hook, "", "POST", path, body); r.Code == 200 || strings.Contains(r.Body.String(), "original_digest") || s.read().sequence != before {
		t.Fatal("canceled read published", r.Code)
	}
	if protectedRequest(h, "", "POST", path, body).Code != 200 || s.read().sequence != before+1 {
		t.Fatal("canceled replay kept reader occupied")
	}
}

func TestRefundTimelineBoundedAndCurrent(t *testing.T) {
	s, h := scaleOpen(t, "", "")
	defer s.close()
	if request(h, "POST", "/api/sample").Code != 200 {
		t.Fatal("sample")
	}
	id := subjectID(t, s, "T-17")
	path := "/api/cases/" + id + "/refund-timeline"
	view := timelineCase(t, h, id, "")
	body := timelineKey(t, view)
	seq := s.read().sequence
	for _, bad := range []string{"{}", body + body, strings.Repeat(" ", 1024) + body,
		strings.Replace(body, "{", `{"path":"private",`, 1),
		strings.Replace(body, "{", `{"artifact":"x",`, 1)} {
		if r := protectedRequest(h, "", "POST", path, bad); r.Code != 400 || bytes.Contains(r.Body.Bytes(), []byte("private")) {
			t.Fatal("unexpected material accepted", r.Code)
		}
	}
	if protectedRequest(h, "", "POST", path+"?file=other", body).Code != 400 {
		t.Fatal("query accepted")
	}
	for _, token := range []string{view.RefundTimeline.Artifact, view.RefundTimeline.OriginalDigest, view.RefundTimeline.Revision} {
		other := strings.Replace(body, `"`+token+`"`, `"`+evidence.HashBytes([]byte("different"))+`"`, 1)
		if protectedRequest(h, "", "POST", path, other).Code != 409 {
			t.Fatal("different history accepted")
		}
	}
	if s.read().sequence != seq {
		t.Fatal("rejected reads were published")
	}

	// Send a second genuine source report for the same task, while Go
	// is reading the original. The read lock must not cover replay.
	interleave := func(_ context.Context) (refundreview.Timeline, error) {
		if busy := protectedRequest(h, "", "POST", path, body); busy.Code != 429 {
			t.Fatal("unbounded concurrent replay", busy.Code)
		}
		source, err := refundreview.Scenario("late-revocation")
		if err != nil {
			t.Fatal(err)
		}
		report, err := refundreview.Evaluate(source)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if res := request(h, "POST", "/api/reports", Artifact{Filename: "later.json", Raw: raw}); res.Code != 200 {
			t.Fatal("independent publication", res.Code, res.Body.String())
		}
		return refundreview.Timeline{OriginalDigest: view.RefundTimeline.OriginalDigest}, nil
	}
	var invoke func(context.Context) (refundreview.Timeline, error)
	router := http.NewServeMux()
	router.HandleFunc("POST /api/cases/{id}/refund-timeline", s.guard(verify, func(w http.ResponseWriter, r *http.Request) { s.showRefundTimeline(w, r, invoke) }))
	for _, failure := range []error{nil, errors.New("private path")} {
		invoke = func(context.Context) (refundreview.Timeline, error) { return refundreview.Timeline{}, failure }
		r := protectedRequest(router, "", "POST", path, body)
		if r.Code != 503 || strings.Contains(r.Body.String(), "private") || s.read().sequence != seq {
			t.Fatal("unverified result", r.Code)
		}
	}
	invoke = interleave
	if r := protectedRequest(router, "", "POST", path, body); r.Code != 409 || strings.Contains(r.Body.String(), "original_digest") {
		t.Fatal("old replay disclosed after replacement", r.Code)
	}
	if s.read().sequence != seq+1 || timelineCase(t, h, id, "").RefundTimeline != nil || protectedRequest(h, "", "POST", path, body).Code != 409 {
		t.Fatal("a different current report re-used the old binding")
	}
}

func TestRefundTimelineVerifyAndWithdrawal(t *testing.T) {
	policy, tokens := makePolicy(t)
	raw, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy, bytes.ReplaceAll(raw, []byte("example-enterprise"), []byte("demo-eu")), 0600); err != nil {
		t.Fatal(err)
	}
	s, h := scaleOpen(t, t.TempDir(), policy)
	defer s.close()
	if protectedRequest(h, tokens["operator"], "POST", "/api/sample", "").Code != 200 {
		t.Fatal("scoped sample")
	}
	id := subjectID(t, s, "T-17")
	path := "/api/cases/" + id + "/refund-timeline"
	view := timelineCase(t, h, id, tokens["reviewer"])
	body := timelineKey(t, view)
	for _, role := range []string{"viewer", "operator"} {
		if timelineCase(t, h, id, tokens[role]).RefundTimeline != nil || protectedRequest(h, tokens[role], "POST", path, body).Code != 403 {
			t.Fatal("unprivileged replay", role)
		}
	}
	if protectedRequest(h, "", "POST", path, body).Code != 401 || protectedRequest(h, tokens["reviewer"], "POST", path, body).Code != 200 {
		t.Fatal("unexpected replay access")
	}
	before := s.read()
	hook := http.NewServeMux()
	hook.HandleFunc("POST /api/cases/{id}/refund-timeline", s.guard(verify, func(w http.ResponseWriter, r *http.Request) {
		s.showRefundTimeline(w, r, func(context.Context) (refundreview.Timeline, error) {
			if err := os.WriteFile(policy, raw, 0600); err != nil {
				t.Fatal(err)
			}
			return refundreview.Timeline{OriginalDigest: view.RefundTimeline.OriginalDigest}, nil
		})
	}))
	if r := protectedRequest(hook, tokens["reviewer"], "POST", path, body); r.Code != 401 || bytes.Contains(r.Body.Bytes(), []byte("original_digest")) || s.read().head != before.head {
		t.Fatal("released a withdrawn replay", r.Code)
	}
}
