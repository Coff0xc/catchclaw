package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

func updateAnalysis(h http.Handler, name, version string, raw []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "http://"+localHost+"/api/analysis/"+name+"/upload", bytes.NewReader(raw))
	req.Header.Set("Origin", "http://"+localHost)
	req.Header.Set("X-CatchClaw-Session", "synthetic")
	req.Header.Set("X-CatchClaw-Revision", version)
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	return res
}

func TestCatalogCasesAndRecovery(t *testing.T) {
	path := t.TempDir()
	s, err := newSession(path, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	if res := request(h, "POST", "/api/analysis/catalog/sample"); res.Code != 200 {
		t.Fatal(res.Body)
	}
	if len(s.read().linkAssets()) != 0 {
		t.Fatal("linked without cases")
	}
	if res := request(h, "POST", "/api/sample"); res.Code != 200 {
		t.Fatal(res.Body)
	}
	w := s.read()
	links := w.linkAssets()
	if len(links) != 6 {
		t.Fatalf("joined %d, want six exact bindings", len(links))
	}
	for _, link := range links {
		if w.byID[link.CaseID].Subject != link.AssetID || link.Evidence == "" {
			t.Fatal(link)
		}
		res := request(h, "GET", "/api/cases/"+link.CaseID)
		if !strings.Contains(res.Body.String(), `"asset_id":"`+link.AssetID+`"`) {
			t.Fatal("missing reverse link")
		}
	}
	digest := w.analyses["catalog"].digest
	if res := updateAnalysis(h, "catalog", digest, catalog.Sample()); res.Code != 200 || s.read().sequence != 2 {
		t.Fatal("replayed input produced duplicate work")
	}
	if res := updateAnalysis(h, "catalog", "", catalog.Sample()); res.Code != 409 {
		t.Fatal("stale write allowed")
	}
	if res := updateAnalysis(h, "catalog", digest, []byte("{}")); res.Code != 400 || s.read().head != w.head {
		t.Fatal("invalid replacement")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	again, err := newSession(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	if !slices.Equal(again.read().linkAssets(), links) || again.read().sequence != 2 {
		t.Fatal("links lost after restart")
	}
}

func TestCatalogLinksRejectDisplayNamesAndWrongEvidence(t *testing.T) {
	s, _ := newSession("", "")
	h := s.handler(localHost)
	if request(h, "POST", "/api/sample").Code != 200 {
		t.Fatal("sample")
	}
	w := s.read()
	for _, problem := range []string{"tenant", "connector", "route", "binding", "late", "expiry", "conflict", "scope", "other origin", "stale source", "older knowledge"} {
		t.Run(problem, func(t *testing.T) {
			r, err := catalog.Evaluate(catalog.Sample())
			if err != nil {
				t.Fatal(err)
			}
			name := "support-mcp"
			if problem == "other origin" {
				name = "mcp-live"
			}
			index := slices.IndexFunc(r.Bindings, func(b catalog.Binding) bool { return b.AssetID == name && (b.RouteRef != "" || b.Component != nil) })
			b := &r.Bindings[index]
			source := slices.IndexFunc(r.Sources, func(v catalog.SourceStatus) bool { return v.ID == b.SourceID })
			switch problem {
			case "tenant":
				r.TenantID = "other"
			case "connector":
				r.Sources[source].Connector = "other"
			case "route":
				b.RouteRef = "new-route"
			case "binding":
				b.BindingID = "new-binding"
			case "late":
				b.ValidFrom = r.At.Add(time.Second)
			case "expiry":
				b.ValidUntil = r.At
			case "conflict":
				other := *b
				other.AssetID = "different"
				r.Bindings = append(r.Bindings, other)
			case "scope":
				r.Environment = "other"
			case "other origin":
				b.Component.Origin = "different"
			case "stale source":
				r.Sources[source].State = "stale"
			case "older knowledge":
				r.KnownAt = r.KnownAt.Add(-time.Minute)
			}
			w.analyses = map[string]analysis{"catalog": {report: r}}
			for _, l := range w.linkAssets() {
				if w.byID[l.CaseID].Subject == name {
					t.Fatal("unsafe join")
				}
			}
		})
	}
}

func TestCatalogRolesAndOfflineContract(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	const route = "/api/analysis/catalog"
	if protectedRequest(h, tokens["viewer"], "POST", route+"/sample", "").Code != 403 {
		t.Fatal("viewer changed catalog")
	}
	if protectedRequest(h, tokens["operator"], "GET", route+"/sample", "").Code != 200 {
		t.Fatal("missing example")
	}
	other := bytes.ReplaceAll(catalog.Sample(), []byte("example-enterprise"), []byte("other-enterprise"))
	if res := protectedRequest(h, tokens["operator"], "POST", route+"/upload", string(other)); res.Code != 403 {
		t.Fatal(res.Code)
	}
	if res := protectedRequest(h, tokens["operator"], "POST", route+"/sample", ""); res.Code != 200 {
		t.Fatal(res.Body)
	}
	if res := protectedRequest(h, tokens["viewer"], "GET", route, ""); res.Code != 200 || !strings.Contains(res.Body.String(), `"registered":21`) {
		t.Fatal("missing catalog")
	}
	var buf bytes.Buffer
	if err := Run([]string{"--analyze", "catalog"}, &buf, io.Discard); err != nil || !bytes.Equal(buf.Bytes(), catalog.Sample()) {
		t.Fatal("template differs")
	}
	buf.Reset()
	var report catalog.Report
	if err := Run([]string{"--analyze", "catalog", "--input", "../catalog/sample.json"}, &buf, io.Discard); err != nil || json.Unmarshal(buf.Bytes(), &report) != nil || report.Summary.Covered != 19 {
		t.Fatal("offline evaluation differs")
	}
	for _, args := range [][]string{{"--analyze", "unknown"}, {"--input", "x"}, {"--analyze", "catalog", "--access", path}} {
		if Run(args, io.Discard, io.Discard) == nil {
			t.Fatal("unsafe flag combination")
		}
	}
}
