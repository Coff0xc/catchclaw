package workbench

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func receiptClient(h http.Handler, token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-CatchClaw-Import", "v1")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		h.ServeHTTP(w, r)
	})
}

func TestImportReceiptIsAtomicAndContainsOnlyGuidance(t *testing.T) {
	s, h := scaleOpen(t, t.TempDir(), "")
	defer s.close()
	h = receiptClient(h, "")
	f := testSamples(t)
	dirty := "private-value"
	bad := func(raw string) Artifact { return Artifact{Filename: dirty + ".json", Raw: []byte(raw)} }
	check := func(files []Artifact, reason string, position int) {
		t.Helper()
		for _, path := range []string{"/api/reports", "/api/reports/inspect"} {
			r := request(h, "POST", path, files...)
			var result struct {
				State    string `json:"state"`
				Reason   string `json:"reason"`
				Position int    `json:"position"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if r.Code != 400 || !strings.HasPrefix(r.Header().Get("Content-Type"), "application/json") ||
				bytes.Contains(r.Body.Bytes(), []byte(dirty)) || dec.Decode(&result) != nil ||
				result.State != "rejected" || result.Reason != reason || result.Position != position {
				t.Fatalf("%s %d %+v, wanted %s at %d", path, r.Code, result, reason, position)
			}
			if before := s.read(); before.sequence != 0 || len(before.Cases)+len(before.Artifacts) > 0 {
				t.Fatal("partial import")
			}
		}
	}
	check([]Artifact{f[1], bad("{")}, "json", 2)
	check([]Artifact{bad(`{"x":1,"x":2}`)}, "json", 1)
	check([]Artifact{f[1], bad(`{"schema":"private-value"}`)}, "report", 2)
	check([]Artifact{f[1], {Filename: dirty + ".txt", Raw: f[0].Raw}}, "format", 2)
	check([]Artifact{{Filename: dirty + ".json", Raw: make([]byte, ingest.MaxInputBytes+1)}}, "size", 1)
	check(slices.Repeat(f[:1], maxReports+1), "capacity", 0)

	r := httptest.NewRecorder()
	writeImportProblem(r, errors.New(dirty))
	if r.Code != 400 || strings.TrimSpace(r.Body.String()) != `{"state":"unknown"}` {
		t.Fatal("unconfirmed storage error was attributed to the selection")
	}
}

func TestImportReceiptCompareAfterUnrelatedPublicationAndRestore(t *testing.T) {
	dir := t.TempDir()
	s, plain := scaleOpen(t, dir, "")
	defer func() { _ = s.close() }()
	h := receiptClient(plain, "")
	files := testSamples(t)
	alias := Artifact{Filename: "renamed.json", Raw: append([]byte("  \n"), files[1].Raw...)}
	compare := func(selected []Artifact, distinct, present int) {
		t.Helper()
		before := s.read()
		orig := request(h, "GET", "/api/cases").Body.String()
		r := request(h, "POST", "/api/reports/inspect", selected...)
		var got importComparison
		want := importComparison{"inspected", len(selected), distinct, present, len(before.Artifacts), len(before.Cases), before.inbox.last.Revision}
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &got) != nil || got != want {
			t.Fatalf("preview %d %+v, want %+v", r.Code, got, want)
		}
		after := s.read()
		if before.sequence != after.sequence || before.head != after.head || before.inbox.last != after.inbox.last ||
			request(h, "GET", "/api/cases").Body.String() != orig {
			t.Fatal("inspection published or altered the journal")
		}
	}
	compare([]Artifact{files[1], alias}, 1, 0)
	// Discard the first receipt. A second client publishes another report.
	if request(h, "POST", "/api/reports", files[1]).Code != 200 {
		t.Fatal("first upload")
	}
	if res := request(plain, "POST", "/api/reports", files[5]); res.Code != 200 || bytes.Contains(res.Body.Bytes(), []byte("state")) {
		t.Fatal("unexpected legacy reply")
	}
	compare([]Artifact{files[1], alias, files[2]}, 2, 1)
	if strings.Contains(request(plain, "GET", "/api/cases").Body.String(), "latest_import") ||
		!strings.Contains(request(h, "GET", "/api/cases").Body.String(), `"latest_import":{"revision":2`) {
		t.Fatal("publication should be available only with the requested format")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, plain = scaleOpen(t, dir, "")
	h = receiptClient(plain, "")
	compare([]Artifact{alias, files[5]}, 2, 2)
	if got := request(h, "POST", "/api/reports", alias, alias); got.Code != 200 ||
		!strings.Contains(got.Body.String(), `"state":"published","added":0,"skipped":2,"reports":2`) {
		t.Fatal("repeat not identified")
	}
	after := s.read()
	if after.sequence != 3 || after.inbox.last.Revision != 2 || !bytes.Equal(after.Artifacts["r1"].Raw, files[1].Raw) {
		t.Fatal("duplicate replaced original bytes or publication")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if result := request(h, "POST", "/api/reports", files[2]); result.Code != 400 ||
		strings.TrimSpace(result.Body.String()) != `{"state":"unknown"}` || s.read().head != after.head {
		t.Fatal("storage failure classified as a known result")
	}
}

func TestImportReceiptScopeAndRoles(t *testing.T) {
	path, tokens := makePolicy(t)
	s, h := scaleOpen(t, t.TempDir(), path)
	defer s.close()
	f := testSamples(t)
	op := receiptClient(h, tokens["operator"])
	for _, route := range []string{"/api/reports/inspect", "/api/sample/inspect"} {
		for _, test := range []struct {
			role   string
			status int
		}{{"", 401}, {"viewer", 403}, {"reviewer", 403}} {
			if request(receiptClient(h, tokens[test.role]), "POST", route, f[1]).Code != test.status {
				t.Fatal("bad access check", test.role)
			}
		}
		if request(Workspace{}.Handler(localHost), "POST", route, f[1]).Code < 400 {
			t.Fatal("read-only route enabled")
		}
	}
	for _, route := range []string{"/api/reports", "/api/reports/inspect"} {
		r := request(op, "POST", route, f[1], f[0])
		if r.Code != 400 || strings.TrimSpace(r.Body.String()) != `{"state":"rejected","reason":"scope"}` {
			t.Fatalf("scope guidance %s", r.Body.String())
		}
	}
	if got := request(op, "POST", "/api/sample/inspect"); got.Code != 200 ||
		!strings.Contains(got.Body.String(), `"selected":9,"distinct":9,"present":0`) || s.read().sequence != 0 {
		t.Fatal("inspection outside sample scope")
	}
	if got := request(op, "POST", "/api/sample"); got.Code != 200 ||
		!strings.Contains(got.Body.String(), `"state":"published","added":9,"skipped":0,"reports":9,"cases":13`) {
		t.Fatal("sample outside scope")
	}
	if strings.Contains(request(receiptClient(h, tokens["viewer"]), "GET", "/api/cases").Body.String(), "latest_import") {
		t.Fatal("operator-only feedback visible")
	}
}
