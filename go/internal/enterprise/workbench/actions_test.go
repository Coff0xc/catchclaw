package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func getCase(t *testing.T, h http.Handler, id string) caseView {
	t.Helper()
	res := request(h, "GET", "/api/cases/"+id)
	var view caseView
	if err := json.Unmarshal(res.Body.Bytes(), &view); err != nil || view.Case == nil {
		t.Fatalf("%v %s", err, res.Body)
	}
	return view
}

func sampleCaseID(t *testing.T, subject string) string {
	t.Helper()
	w, err := Load("sample")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range w.Cases {
		if c.Subject == subject {
			return c.ID
		}
	}
	t.Fatalf("missing sample case %s", subject)
	return ""
}

func TestSevenKernelRunsMatchCLIReports(t *testing.T) {
	h := InteractiveHandler(localHost)
	files := testSamples(t)
	// Start with only the three discovery reports. No saved review is
	// available to either the handler or the verifier as a result.
	if res := request(h, "POST", "/api/reports", files[0], files[1], files[5]); res.Code != 200 {
		t.Fatal(res.Body)
	}
	for _, tc := range []struct {
		subject, source string
		index           int
	}{
		{"agent-admin", "repair", 2}, {"support-mcp", "repair", 3}, {"support-mcp", "follow", 4},
		{"model-live", "repair", 6}, {"mcp-live", "repair", 7}, {"plugin-live", "repair", 8}, {"mcp-live", "follow", 9},
	} {
		id := sampleCaseID(t, tc.subject)
		res := request(h, "POST", "/api/cases/"+id+"/verify/"+tc.source)
		var run reviewRun
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &run) != nil {
			t.Fatalf("%s: %d %s", tc.subject, res.Code, res.Body)
		}
		got := request(h, "GET", "/api/reports/"+run.Artifact)
		if !bytes.Equal(got.Body.Bytes(), files[tc.index].Raw) {
			t.Fatalf("%s differs from CLI: %s", files[tc.index].Filename, got.Body)
		}
		view := getCase(t, h, id)
		if !view.Reviewed || len(view.Runs) != run.Number || view.Runs[0] != run || view.Decision != run.Decision {
			t.Fatalf("view and run differ: %+v", run)
		}
	}
	if res := request(h, "POST", "/api/sample"); !bytes.Contains(res.Body.Bytes(), []byte(`"skipped":10`)) {
		t.Fatal(res.Body)
	}
	id := sampleCaseID(t, "mcp-live")
	if res := request(h, "POST", "/api/cases/"+id+"/verify/repair"); res.Code != 200 {
		t.Fatal(res.Body)
	}
	v := getCase(t, h, id)
	if len(v.Runs) != 3 || v.Runs[0].Decision != "ready_to_close" || v.Decision != "reopened" || len(v.Events) != 3 ||
		v.Runs[0].Artifact != v.Runs[2].Artifact || v.Runs[0].InputDigest == v.Runs[1].InputDigest {
		t.Fatalf("history %+v", v)
	}
}

func uploadReview(h http.Handler, id string, raw []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "http://"+localHost+"/api/cases/"+id+"/verify/upload", bytes.NewReader(raw))
	req.Header.Set("Origin", "http://"+localHost)
	req.Header.Set("X-CatchClaw-Session", "synthetic")
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	return res
}

func TestVerifyUploadedEvidenceAndRejectOtherCases(t *testing.T) {
	files := testSamples(t)
	h := InteractiveHandler(localHost)
	request(h, "POST", "/api/reports", files[0], files[1], files[5])
	id := sampleCaseID(t, "support-mcp")
	materialURL := "/api/cases/" + id + "/material"
	raw := request(h, "GET", materialURL).Body.Bytes()
	var in reviewInput
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"agent-admin", "mcp-live", "T-17"} {
		other := sampleCaseID(t, subject)
		if res := uploadReview(h, other, raw); res.Code != 400 {
			t.Fatal(res.Body)
		}
	}
	for _, bad := range [][]byte{
		files[3].Raw,
		bytes.ReplaceAll(raw, []byte("support-mcp-binding-v1"), []byte("another-binding")),
		bytes.ReplaceAll(raw, []byte("example-enterprise"), []byte("another-tenant")),
		bytes.ReplaceAll(raw, []byte("synthetic"), []byte("field")),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"decision":"ready_to_close","schema":`), 1),
	} {
		if res := uploadReview(h, id, bad); res.Code != 400 {
			t.Fatalf("accepted invalid material: %s", res.Body)
		}
	}
	if res := request(h, "POST", "/api/cases/"+id+"/verify/forged"); res.Code != 400 {
		t.Fatal(res.Body)
	}
	if v := getCase(t, h, id); len(v.Runs) != 0 || v.Reviewed || len(v.Events) != 1 {
		t.Fatal("rejected input altered history")
	}
	if res := uploadReview(h, id, raw); res.Code != 200 || !bytes.Contains(res.Body.Bytes(), []byte("reopened")) {
		t.Fatal(res.Body)
	}
	if res := request(h, "POST", "/api/cases/"+sampleCaseID(t, "mcp-secondary")+"/verify/repair"); res.Code != 400 {
		t.Fatal(res.Body)
	}
	w, err := Load("sample")
	if err != nil {
		t.Fatal(err)
	}
	if res := uploadReview(w.Handler(localHost), id, raw); res.Code < 400 {
		t.Fatal("read-only verification")
	}
	if res := request(w.Handler(localHost), "GET", materialURL); res.Code != 404 {
		t.Fatal("read-only material")
	}
}

func TestKernelUsesIndependentEvidence(t *testing.T) {
	files := testSamples(t)
	for _, tc := range []struct{ subject, from, to, want string }{
		{"support-mcp", `"outcome":"denied"`, `"outcome":"allowed"`, "failed"},
		{"support-mcp", "gateway-v2", "wrong-revision", "needs_evidence"},
		{"mcp-live", "1.3.1", "wrong-version", "needs_evidence"},
		{"mcp-live", `"outcome":"passed"`, `"outcome":"failed"`, "failed"},
		{"support-mcp", "", "", "needs_evidence"},
		{"mcp-live", "", "", "needs_evidence"},
	} {
		h := InteractiveHandler(localHost)
		request(h, "POST", "/api/reports", files[1], files[5])
		id := sampleCaseID(t, tc.subject)
		var in reviewInput
		raw := request(h, "GET", "/api/cases/"+id+"/material").Body.Bytes()
		if err := json.Unmarshal(raw, &in); err != nil {
			t.Fatal(err)
		}
		if tc.from == "" {
			var exports []json.RawMessage
			for _, data := range in.Exports {
				if !bytes.Contains(data, []byte(`"source_id":"business"`)) {
					exports = append(exports, data)
				}
			}
			in.Exports = exports
		} else if tc.want == "failed" {
			for i, data := range in.Exports {
				in.Exports[i] = bytes.ReplaceAll(data, []byte(tc.from), []byte(tc.to))
			}
		} else {
			in.Change = bytes.ReplaceAll(in.Change, []byte(tc.from), []byte(tc.to))
		}
		raw, _ = json.Marshal(in)
		res := uploadReview(h, id, raw)
		v := getCase(t, h, id)
		if res.Code != 200 || v.Decision != tc.want || v.Events[0].Review.CloseRecommended {
			t.Fatalf("%s %s: %d %s", tc.subject, tc.from, res.Code, res.Body)
		}
	}
}

func TestConcurrentRunsRetainHistory(t *testing.T) {
	h := InteractiveHandler(localHost)
	request(h, "POST", "/api/sample")
	id := sampleCaseID(t, "support-mcp")
	var group sync.WaitGroup
	for range 6 {
		group.Go(func() {
			if res := request(h, "POST", "/api/cases/"+id+"/verify/repair"); res.Code != 200 {
				t.Error(res.Body)
			}
			request(h, "GET", "/api/cases/"+id)
		})
	}
	group.Wait()
	v := getCase(t, h, id)
	if len(v.Runs) != 6 || len(v.Events) != 3 || v.Decision != "reopened" {
		t.Fatal("lost runs or changed report history")
	}
}

func TestImportedCaseUsesItsOwnMaterial(t *testing.T) {
	h := InteractiveHandler(localHost)
	files := testSamples(t)
	id := sampleCaseID(t, "mcp-live")
	request(h, "POST", "/api/reports", files[5])
	input := request(h, "GET", "/api/cases/"+id+"/material").Body.Bytes()
	other := func(raw []byte) []byte {
		return bytes.ReplaceAll(raw, []byte("example-enterprise"), []byte("another-synthetic-tenant"))
	}
	report := files[5]
	report.Raw = other(report.Raw)
	if res := request(h, "POST", "/api/reports", report); res.Code != 200 {
		t.Fatal(res.Body)
	}
	var list struct{ Cases []Summary }
	if err := json.Unmarshal(request(h, "GET", "/api/cases").Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	for _, c := range list.Cases {
		if c.Subject != "mcp-live" || c.ID == id {
			continue
		}
		if v := getCase(t, h, c.ID); len(v.Actions) != 1 || v.Actions[0] != "upload" {
			t.Fatal("offered another tenant's embedded material")
		}
		if res := uploadReview(h, c.ID, input); res.Code != 400 {
			t.Fatal("accepted another tenant's evidence")
		}
		if res := uploadReview(h, c.ID, other(input)); res.Code != 200 {
			t.Fatal(res.Body)
		}
		if getCase(t, h, c.ID).Decision != "reopened" || getCase(t, h, id).Decision != "affected" {
			t.Fatal("verification escaped its selected case")
		}
		return
	}
	t.Fatal("imported deployment missing")
}
