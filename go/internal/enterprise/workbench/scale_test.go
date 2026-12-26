package workbench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
)

// Exercise the same multipart importer, session guard and HTTP routes used by
// an operator. No network listener, generated case or direct DB insert.
func scaleUpload(t testing.TB, h http.Handler, token string, files []Artifact, status int) receipt {
	t.Helper()
	var data bytes.Buffer
	form := multipart.NewWriter(&data)
	for _, file := range files {
		part, err := form.CreateFormFile("reports", file.Filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(file.Raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "http://"+localHost+"/api/reports", &data)
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.Header.Set("Origin", "http://"+localHost)
	req.Header.Set("X-CatchClaw-Session", "synthetic")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	if res.Code != status {
		t.Fatalf("scale import returned %d: %.200s", res.Code, res.Body.Bytes())
	}
	var result receipt
	if res.Code == 200 && json.Unmarshal(res.Body.Bytes(), &result) != nil {
		t.Fatal("missing import receipt")
	}
	return result
}

func scaleOpen(t testing.TB, dir, policy string) (*session, http.Handler) {
	t.Helper()
	s, err := newSession(dir, policy)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.handler(localHost)
}

func scaleRead[T any](t testing.TB, h http.Handler, token, method, path, body string) T {
	t.Helper()
	r := protectedRequest(h, token, method, path, body)
	var v T
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &v) != nil {
		t.Fatalf("%s returned %d: %.200s", path, r.Code, r.Body.Bytes())
	}
	return v
}

const scaleFilter = `{"domain":"cases","group":"risk"}`

func scaleCheckCases(t testing.TB, w snapshot, n, rounds int) {
	t.Helper()
	owners := map[string]int{}
	groups := map[string]int{}
	events := 0
	if len(w.Cases) != n || len(w.byID) != n || len(w.Artifacts) != rounds {
		t.Fatal("incorrect publication totals")
	}
	for i := range w.Cases {
		c := &w.Cases[i]
		if c.Subject != fmt.Sprintf("scale-%04d", i) || c.Owner != fmt.Sprintf("scale-team-%d", i%5) ||
			c.Scope != scoped("example-enterprise", "eu-demo", w.Cases[0].Scope.Scope) ||
			c.Scope.Environment != "prod-sim" || c.Scope.Connector != "public-ingress" ||
			w.byID[c.ID] != c || len(c.Events) != rounds || c.Lifecycle == nil || c.Lifecycle.CloseRecommended {
			t.Fatalf("unexpected case composition at %d", i)
		}
		_, group := rank(c.Summary)
		groups[group]++
		owners[c.Owner]++
		for j, e := range c.Events {
			if e.At.Minute() != rounds-j || e.Owner != c.Owner || e.Decision != c.Decision ||
				e.Filename != fmt.Sprintf("report-%02d.json", rounds-j) || e.KnownAt != e.At {
				t.Fatalf("history mismatch at %s event %d: %+v", c.Subject, j, e)
			}
			events++
		}
	}
	if len(owners) != 5 || len(groups) != 3 || events != n*rounds || groups["risk"] != n*4/10 || groups["incomplete"] != n/5 || groups["monitor"] != n*4/10 {
		t.Fatalf("unexpected owners, events or groups: %v, %d, %v", owners, events, groups)
	}
	for _, total := range owners {
		if total != n/5 {
			t.Fatal("owner distribution changed")
		}
	}
}

func TestWorkbenchScalePublishedWindows(t *testing.T) {
	for _, n := range scaleSizes {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			files := scaleFiles(t, n)
			s, h := scaleOpen(t, "", "")
			defer s.close()
			result := scaleUpload(t, h, "", files, 200)
			if result != (receipt{Added: scaleHistory, Reports: scaleHistory, Cases: n}) {
				t.Fatal(result)
			}
			w := s.read()
			scaleCheckCases(t, w, n, scaleHistory)
			home := scaleRead[workspaceView](t, h, "", "GET", "/api/home", "")
			list := scaleRead[workspaceView](t, h, "", "GET", "/api/cases", "")
			if home.Overview == nil || home.Overview.Delivery == nil || home.Overview.Delivery.Uncertain != n/5 ||
				len(home.Overview.Delivery.Rows) != n*4/10 || len(home.Overview.Notices) != n || home.Overview.Notices[0].Reason != "risk" ||
				home.Overview.Notices[0].ID != w.Cases[0].ID || list.Overview != nil || len(list.Cases) != n || len(home.Cases) != n {
				t.Fatal("home or case list lost an actionable case")
			}
			for i, c := range w.Cases {
				if home.Cases[i].ID != c.ID || list.Cases[i].ID != c.ID {
					t.Fatal("home/list order changed")
				}
			}
			for _, group := range []string{"", "risk", "incomplete", "monitor"} {
				var want, got []string
				for _, c := range w.Cases {
					_, g := rank(c.Summary)
					if group == "" || g == group {
						want = append(want, c.ID)
					}
				}
				q := triageFilter{Domain: "cases", Group: group}
				for q.Page <= len(want)/triageSize+1 {
					page := scaleRead[triagePage](t, h, "", "POST", "/api/triage", string(scaleJSON(t, q)))
					if page.Cases != n || page.Gaps != n/5 || page.Unowned != 0 || page.Matched != len(want) || page.Page != q.Page ||
						page.Size != triageSize || len(page.Rows) != min(triageSize, max(0, len(want)-q.Page*triageSize)) {
						t.Fatalf("incomplete triage page %d for %q", q.Page, group)
					}
					for _, row := range page.Rows {
						c := w.byID[row.CaseID]
						if c == nil || c.Owner != row.Owner || c.Subject != row.Subject {
							t.Fatal("triage identity mismatch")
						}
						got = append(got, row.CaseID)
					}
					q.Page, q.Revision = q.Page+1, page.Revision
				}
				if group == "" {
					slices.Sort(want)
					slices.Sort(got)
				}
				if !slices.Equal(got, want) {
					t.Fatalf("skipped or repeated rows for %q", group)
				}
			}
			for _, i := range []int{0, 4, n - 7, n - 1} {
				c := w.Cases[i]
				view := scaleRead[caseView](t, h, "", "GET", "/api/cases/"+c.ID, "")
				if view.Case == nil || view.Subject != c.Subject || view.Owner != c.Owner || len(view.Events) != scaleHistory ||
					view.Events[0].Artifact != "r3" || view.Events[2].Artifact != "r1" {
					t.Fatalf("detail lost history: %d", i)
				}
			}
			q := triageFilter{Domain: "cases", Group: "risk", Search: fmt.Sprintf("scale-%04d", n-7)}
			found := scaleRead[triagePage](t, h, "", "POST", "/api/triage", string(scaleJSON(t, q)))
			if found.Matched != 1 || len(found.Rows) != 1 || found.Rows[0].CaseID != w.Cases[n-7].ID {
				t.Fatal("last risk not reachable")
			}
			if got := scaleUpload(t, h, "", files, 200); got != (receipt{Skipped: scaleHistory, Reports: scaleHistory, Cases: n}) {
				t.Fatal(got)
			}
			scaleCheckCases(t, s.read(), n, scaleHistory)
		})
	}
}

func TestWorkbenchScaleAuthorityReplacementRestart(t *testing.T) {
	files := scaleFiles(t, 100)
	path, tokens := makePolicy(t)
	dir := t.TempDir()
	s, h := scaleOpen(t, dir, path)
	defer func() {
		if s != nil {
			_ = s.close()
		}
	}()
	actor := tokens["operator"]
	viewer := tokens["viewer"]
	scaleUpload(t, h, viewer, files, 403)
	scaleUpload(t, h, actor, files[:2], 200)
	before := s.read()
	scaleCheckCases(t, before, 100, 2)
	page := scaleRead[triagePage](t, h, viewer, "POST", "/api/triage", scaleFilter)
	home := scaleRead[workspaceView](t, h, actor, "GET", "/api/home", "")
	limited := scaleRead[workspaceView](t, h, viewer, "GET", "/api/home", "")
	if home.Overview.Delivery == nil || len(home.Assignees) == 0 || limited.Overview.Delivery != nil || len(limited.Assignees) != 0 ||
		limited.Actor.Role != "viewer" || limited.Actor.Name == home.Actor.Name {
		t.Fatal("role-specific data crossed requests")
	}
	scaleUpload(t, h, actor, []Artifact{files[2], scaleReport(t, 10, 1, "other-tenant")}, 400)
	if s.read().head != before.head || len(s.read().Artifacts) != 2 {
		t.Fatal("partial or out-of-scope publication")
	}
	q := triageFilter{Domain: "cases", Group: "risk", Page: 1, Revision: page.Revision}
	check := func(code int) {
		r := protectedRequest(h, viewer, "POST", "/api/triage", string(scaleJSON(t, q)))
		if r.Code != code {
			t.Fatalf("cursor returned %d, expected %d", r.Code, code)
		}
	}
	check(200)
	// Readers may finish either publication. A response must never combine
	// the report count of one with the summaries of another.
	const readers = 20
	output := make([]*httptest.ResponseRecorder, readers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range readers {
		wg.Go(func() {
			<-start
			output[i] = protectedRequest(h, viewer, "GET", "/api/cases", "")
		})
	}
	close(start)
	scaleUpload(t, h, actor, files[2:], 200)
	wg.Wait()
	check(409)
	after := s.read()
	scaleCheckCases(t, after, 100, 3)
	scaleCheckCases(t, before, 100, 2)
	for _, r := range output {
		var got workspaceView
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &got) != nil || got.Reports < 2 || got.Reports > 3 || len(got.Cases) != 100 {
			t.Fatal("unexpected concurrent read")
		}
		for _, c := range got.Cases {
			if c.At.Minute() != got.Reports {
				t.Fatal("mixed publication")
			}
		}
	}
	expected := protectedRequest(h, viewer, "GET", "/api/cases", "")
	if expected.Code != 200 {
		t.Fatal(expected.Code)
	}
	policy := leasePolicy(t, path)
	changed := policy
	changed.Users = slices.Clone(policy.Users)
	for i, u := range changed.Users {
		if u.Role == "viewer" {
			changed.Users[i].Revoked = true
		}
	}
	writeLeasePolicy(t, path, changed)
	for _, route := range []string{"/api/cases", "/api/home", "/api/triage", "/api/cases/" + after.Cases[0].ID} {
		r := protectedRequest(h, viewer, "GET", route, "")
		if r.Code != 401 || bytes.Contains(r.Body.Bytes(), []byte("scale-")) {
			t.Fatalf("revoked reader could access %s", route)
		}
	}
	writeLeasePolicy(t, path, policy)
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s = nil
	s, h = scaleOpen(t, dir, path)
	check(409)
	scaleCheckCases(t, s.read(), 100, 3)
	got := protectedRequest(h, viewer, "GET", "/api/cases", "")
	if got.Code != 200 || !bytes.Equal(expected.Body.Bytes(), got.Body.Bytes()) {
		t.Fatal("restart changed list bytes")
	}
}

// The encoder and projection timings are diagnostics, not extra work to add
// to the HTTP times. Each sub-benchmark excludes setup and publication.
func BenchmarkWorkbenchScaleComponents(b *testing.B) {
	s, h := scaleOpen(b, "", "")
	defer s.close()
	scaleUpload(b, h, "", scaleFiles(b, 500), 200)
	w := s.read()
	p := principal{Name: "local", Role: "admin"}
	components := map[string]func(){
		"summary_json": func() {
			if err := json.NewEncoder(io.Discard).Encode(w.summaries); err != nil {
				b.Fatal(err)
			}
		},
		"overview_projection":  func() { _, _ = s.overviewSnapshot(true, p) },
		"triage_projection":    func() { _ = w.triage(triageFilter{Domain: "cases", Group: "risk"}) },
		"detail_sample_lookup": func() { _, _ = sampleInput(&w.Cases[0]) },
		"list_http":            func() { _ = protectedRequest(h, "", "GET", "/api/cases", "") },
		"home_http":            func() { _ = protectedRequest(h, "", "GET", "/api/home", "") },
	}
	for _, name := range []string{"summary_json", "overview_projection", "triage_projection", "detail_sample_lookup", "list_http", "home_http"} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			f := components[name]
			for b.Loop() {
				f()
			}
		})
	}
}
