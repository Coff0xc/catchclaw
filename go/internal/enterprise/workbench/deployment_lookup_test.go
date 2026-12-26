package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

func deploymentResponse(h http.Handler, token, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "http://"+localHost+path, nil)
	r.Header.Set("Origin", "http://"+localHost)
	r.Header.Set("X-CatchClaw-Deployments", "current")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, r)
	return res
}

func TestDeploymentLookupMatchesDetailsAndTriage(t *testing.T) {
	h := InteractiveHandler(localHost)
	if r := request(h, "POST", "/api/sample"); r.Code != 200 {
		t.Fatal(r.Body)
	}
	id := sampleCaseID(t, "support-mcp")
	const key = "deployment-support-mcp"
	static, err := Load("sample")
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []http.Handler{h, static.Handler(localHost)} {
		for _, path := range []string{"/api/home", "/api/cases"} {
			ordinary := request(service, "GET", path)
			withIDs := deploymentResponse(service, "", path)
			var info struct {
				Deployments map[string]string `json:"deployments"`
			}
			if ordinary.Code != 200 || bytes.Contains(ordinary.Body.Bytes(), []byte(`"deployments":`)) || withIDs.Code != 200 || json.Unmarshal(withIDs.Body.Bytes(), &info) != nil || info.Deployments[id] != key {
				t.Errorf("expected the explicit current deployment for %s only when requested", path)
			}
			if val := ticketAttribute(getCase(t, service, id).Events[0], "deployment"); val != key {
				t.Fatal("detail lost original deployment")
			}
		}
	}
	for _, term := range []string{"deployment-support-mcp", "  DEPLOYMENT-SUPport-MCP  ", "support-mcp", "team-support-mcp"} {
		p := readTriage(t, h, triageFilter{Search: term})
		if p.Matched != 1 || len(p.Rows) != 1 || p.Rows[0].CaseID != id {
			t.Errorf("missing exact original case for %q", term)
		}
	}
	if got := readTriage(t, h, triageFilter{Search: "deployment-unobserved-mcp"}); got.Matched != 1 || got.Rows[0].Group != "incomplete" {
		t.Error("a missing external result should not erase a documented asset")
	}
	if got := readTriage(t, h, triageFilter{Search: "deployment-mcp-live"}); got.Matched != 0 {
		t.Error("constructed a deployment ID from the subject")
	}
}

func TestDeploymentLookupFollowsBindingsNotNames(t *testing.T) {
	for _, tc := range []struct {
		name                string
		round               int
		otherTenant, rebind bool
		prior, current      int
	}{
		{"changed deployment", 2, false, false, 0, 1},
		{"new binding", 2, false, true, 0, 1},
		{"tie across bindings", 1, false, true, 0, 0},
		{"conflicting facts", 1, false, false, 0, 0},
		{"same endpoint in another tenant", 2, true, true, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := scaleReport(t, 10, 1, "example-enterprise")
			tenant := "example-enterprise"
			if tc.otherTenant {
				tenant = "other-tenant"
			}
			second := scaleReport(t, 10, tc.round, tenant)
			second.Filename = "changed.json"
			second.Raw = bytes.ReplaceAll(second.Raw, []byte("deployment-0003"), []byte("renamed-asset"))
			if tc.rebind {
				second.Raw = bytes.ReplaceAll(second.Raw, []byte("binding-0003"), []byte("replacement-binding"))
			}
			for _, files := range [][]Artifact{{first, second}, {second, first}} {
				h := InteractiveHandler(localHost)
				scaleUpload(t, h, "", files, 200)
				for name, count := range map[string]int{"deployment-0003": tc.prior, "renamed-asset": tc.current, "deployment-0004": 1} {
					if tc.otherTenant && name == "deployment-0004" {
						count = 2
					}
					got := readTriage(t, h, triageFilter{Search: name})
					if got.Matched != count {
						t.Errorf("got %d instead of %d for %s", got.Matched, count, name)
					}
				}
				if tc.otherTenant {
					scope := boundary{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim"}
					if got := readTriage(t, h, triageFilter{Scope: &scope, Search: "renamed-asset"}); got.Matched != 0 {
						t.Error("other tenant imported as local")
					}
				}
			}
		})
	}
}

func TestDeploymentLookupRequiresAnAssetCitation(t *testing.T) {
	h := InteractiveHandler(localHost)
	file := scaleReport(t, 10, 1, "example-enterprise")
	var report perimeter.Report
	if err := json.Unmarshal(file.Raw, &report); err != nil {
		t.Fatal(err)
	}
	r := report.Findings[4]
	r.Evidence = slices.DeleteFunc(r.Evidence, func(c perimeter.Citation) bool { return c.Role == "asset" })
	report.Findings = []perimeter.Finding{r}
	file.Raw = scaleJSON(t, report)
	scaleUpload(t, h, "", []Artifact{file}, 200)
	if got := readTriage(t, h, triageFilter{Search: "deployment-0004"}); got.Matched != 0 {
		t.Error("missing citation treated as current")
	}
	if got := readTriage(t, h, triageFilter{Search: "scale-0004"}); got.Matched != 1 {
		t.Error("historical subject no longer searchable")
	}
}

func TestDeploymentLookupWithdrawsASupersededBinding(t *testing.T) {
	h := InteractiveHandler(localHost)
	scaleUpload(t, h, "", []Artifact{scaleReport(t, 10, 1, "example-enterprise")}, 200)
	q := triageFilter{Search: "deployment-0003"}
	first := readTriage(t, h, q)
	if first.Matched != 1 || first.Rows[0].Deployment != q.Search {
		t.Fatal("no binding on first publication")
	}
	file := scaleReport(t, 10, 2, "example-enterprise")
	var r perimeter.Report
	if err := json.Unmarshal(file.Raw, &r); err != nil {
		t.Fatal(err)
	}
	f := r.Findings[3]
	stale := f
	stale.Evidence = slices.Clone(f.Evidence)
	stale.Evidence[0].ObservedAt = r.At.Add(-time.Duration(r.MaxAgeMS+1) * time.Millisecond)
	r.Findings = []perimeter.Finding{stale}
	file.Raw = scaleJSON(t, r)
	scaleUpload(t, h, "", []Artifact{file}, 400)
	if p := readTriage(t, h, q); p.Revision != first.Revision || p.Matched != 1 {
		t.Fatal("expired input was published")
	}

	// The latest explicit report for this endpoint lost its binding.
	f.Asset, f.Gateway, f.External, f.Evidence = nil, nil, nil, nil
	f.Decision, f.Reasons = "needs_evidence", []string{"asset_missing"}
	r.Findings = []perimeter.Finding{f}
	file.Raw = scaleJSON(t, r)
	scaleUpload(t, h, "", []Artifact{file}, 200)
	if got := readTriage(t, h, q); got.Matched != 0 {
		t.Fatal("fell back to the previous registered deployment")
	}
	if got := readTriage(t, h, triageFilter{Search: "scale-0003"}); got.Matched != 2 {
		t.Fatal("lost the historical binding or the open lead")
	}
	if got := readTriage(t, h, triageFilter{Search: "deployment-0004"}); got.Matched != 1 {
		t.Fatal("unrelated endpoint hidden")
	}
}

func TestDeploymentLookupKeepsThePublicationAndAuthority(t *testing.T) {
	path, tokens := makePolicy(t)
	dir := t.TempDir()
	s, h := scaleOpen(t, dir, path)
	defer func() {
		if s != nil {
			_ = s.close()
		}
	}()
	files := scaleFiles(t, 500)
	viewer := tokens["viewer"]
	scaleUpload(t, h, tokens["operator"], files[:2], 200)
	base := subjectID(t, s, "scale-0493")
	for _, key := range []string{"", "invalid"} {
		if res := deploymentResponse(h, key, "/api/cases"); res.Code != 401 || bytes.Contains(res.Body.Bytes(), []byte("deployment-0493")) {
			t.Fatal("unauthorized list")
		}
	}
	p := scaleRead[triagePage](t, h, viewer, "POST", "/api/triage", `{"search":"deployment-0"}`)
	if p.Matched != 500 || len(p.Rows) != triageSize {
		t.Fatal("deployment filter applied after pagination")
	}
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		page := scaleRead[triagePage](t, h, viewer, "POST", "/api/triage", string(scaleJSON(t, triageFilter{Revision: p.Revision, Search: "deployment-0", Page: i})))
		for _, row := range page.Rows {
			if seen[row.CaseID] {
				t.Fatal("repeated match")
			}
			seen[row.CaseID] = true
		}
	}
	if !seen[base] || len(seen) != 500 {
		t.Fatal("lost late deployment")
	}
	files[2].Raw = bytes.ReplaceAll(files[2].Raw, []byte("deployment-0493"), []byte("changed-0493"))
	const readers = 20
	results := make([]*httptest.ResponseRecorder, readers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range readers {
		wg.Go(func() { <-start; results[i] = deploymentResponse(h, viewer, "/api/cases") })
	}
	close(start)
	scaleUpload(t, h, tokens["operator"], files[2:], 200)
	wg.Wait()
	for _, res := range results {
		var view struct {
			Reports     int               `json:"reports"`
			Deployments map[string]string `json:"deployments"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &view) != nil || len(view.Deployments) != 500 ||
			view.Deployments[base] != map[int]string{2: "deployment-0493", 3: "changed-0493"}[view.Reports] ||
			bytes.Contains(res.Body.Bytes(), []byte(`"assignees":`)) || bytes.Contains(res.Body.Bytes(), []byte("source_run_ref")) {
			t.Fatal("mixed publication or private details")
		}
	}
	stale := string(scaleJSON(t, triageFilter{Revision: p.Revision, Search: "deployment-0", Page: 1}))
	if r := protectedRequest(h, viewer, "POST", "/api/triage", stale); r.Code != 409 {
		t.Fatal("stale page accepted")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, h = scaleOpen(t, dir, path)
	current := scaleRead[triagePage](t, h, viewer, "POST", "/api/triage", `{"search":"changed-0493"}`)
	previous := scaleRead[triagePage](t, h, viewer, "POST", "/api/triage", `{"search":"deployment-0493"}`)
	if current.Matched != 1 || current.Rows[0].CaseID != base || previous.Matched != 0 {
		t.Fatal("restart changed deployment lookup")
	}
}
