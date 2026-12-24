package workbench

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const localHost = "127.0.0.1:8888"

func request(h http.Handler, method, path string, files ...Artifact) *httptest.ResponseRecorder {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for _, f := range files {
		part, err := w.CreateFormFile("reports", f.Filename)
		if err != nil {
			panic(err)
		}
		_, _ = part.Write(f.Raw)
	}
	_ = w.Close()
	req := httptest.NewRequest(method, "http://"+localHost+path, &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Origin", "http://"+localHost)
	req.Header.Set("X-CatchClaw-Session", "synthetic")
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	return res
}

func testSamples(t *testing.T) []Artifact {
	t.Helper()
	files, err := sampleReports()
	if err != nil || len(files) != 10 {
		t.Fatalf("sample %v %d", err, len(files))
	}
	return files
}

func TestInteractiveSessionMatchesManifest(t *testing.T) {
	h := InteractiveHandler(localHost)
	if res := request(h, "GET", "/api/cases"); !strings.Contains(res.Body.String(), `"cases":[]`) {
		t.Fatal(res.Body)
	}
	for _, want := range []string{`"added":10,"skipped":0`, `"added":0,"skipped":10`} {
		res := request(h, "POST", "/api/sample")
		if res.Code != 200 || !strings.Contains(res.Body.String(), want) {
			t.Fatal(res.Code, res.Body)
		}
	}
	w, err := Load("sample")
	if err != nil || len(w.Cases) != 14 {
		t.Fatal(err)
	}
	reopened, reviewed := 0, 0
	for _, c := range w.Cases {
		res := request(h, "GET", "/api/cases/"+c.ID)
		var got Case
		if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(c)
		actual, _ := json.Marshal(got)
		if !bytes.Equal(actual, want) {
			t.Fatalf("case mismatch: %s", c.Subject)
		}
		if c.Decision == "reopened" {
			reopened++
		}
		if c.Reviewed {
			reviewed++
		}
	}
	if reopened != 2 || reviewed != 5 {
		t.Fatal(reopened, reviewed)
	}
}

func TestUploadIsAtomicAndKeepsEarlierEvidence(t *testing.T) {
	h := InteractiveHandler(localHost)
	files := testSamples(t)
	if res := request(h, "POST", "/api/reports", files[1]); res.Code != 200 {
		t.Fatal(res.Body)
	}
	prev := request(h, "GET", "/api/cases").Body.String()
	for _, raw := range [][]byte{
		[]byte("{"), []byte(`{"schema":"other"}`), []byte(`{"schema":"x","schema":"y"}`),
		bytes.Replace(files[2].Raw, []byte(`"close_recommended":true`), []byte(`"close_recommended":false`), 1),
		bytes.Replace(files[2].Raw, []byte(`"gateway-v2"`), []byte(`"wrong-revision"`), 1),
		bytes.Replace(files[7].Raw, []byte(`"1.3.1"`), []byte(`"wrong-version"`), 1),
		bytes.Replace(files[0].Raw, []byte(`"violated"`), []byte(`"invented"`), 1),
		bytes.Replace(files[1].Raw, []byte(`"max_age_ms"`), []byte(`"other"`), 1),
		bytes.Repeat([]byte("x"), ingest.MaxInputBytes+1),
	} {
		res := request(h, "POST", "/api/reports", files[0], Artifact{Filename: "bad.json", Raw: raw})
		if res.Code != 400 || !strings.Contains(res.Body.String(), "bad.json") {
			t.Fatal(res.Code, res.Body)
		}
		if got := request(h, "GET", "/api/cases").Body.String(); got != prev {
			t.Fatal("partial write")
		}
	}
	if res := request(h, "POST", "/api/reports", files[4], files[3], files[1]); res.Code != 200 || !strings.Contains(res.Body.String(), `"added":2,"skipped":1`) {
		t.Fatal(res.Body)
	}
	if res := request(h, "GET", "/api/cases"); !strings.Contains(res.Body.String(), `"decision":"reopened"`) {
		t.Fatal(res.Body)
	}
	if res := request(h, "GET", "/api/reports/r2"); !bytes.Equal(res.Body.Bytes(), files[4].Raw) {
		t.Fatal("original changed")
	}
}

func TestLocalActionsRequireOriginAndInteractiveSession(t *testing.T) {
	h := InteractiveHandler(localHost)
	for _, origin := range []string{"", "https://outside.example", "http://" + localHost} {
		req := httptest.NewRequest("POST", "http://"+localHost+"/api/sample", nil)
		req.Header.Set("Origin", origin)
		if origin != "http://"+localHost {
			req.Header.Set("X-CatchClaw-Session", "synthetic")
		}
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != 403 {
			t.Fatal(origin, res.Code)
		}
	}
	for _, path := range []string{"/api/sample", "/api/reports"} {
		if res := request(Workspace{}.Handler(localHost), "POST", path); res.Code < 400 {
			t.Fatal("read-only write")
		}
	}
}

func TestConcurrentImportsKeepBothBatches(t *testing.T) {
	h := InteractiveHandler(localHost)
	files := testSamples(t)
	var g sync.WaitGroup
	for _, f := range files {
		g.Go(func() {
			if res := request(h, "POST", "/api/reports", f); res.Code != 200 {
				t.Error(res.Body)
			}
			request(h, "GET", "/api/cases")
		})
	}
	g.Wait()
	if res := request(h, "POST", "/api/sample"); !strings.Contains(res.Body.String(), `"skipped":10,"reports":10,"cases":14`) {
		t.Fatal(res.Body)
	}
}
