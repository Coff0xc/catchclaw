package workbench

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/portable"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func submitDependent(h http.Handler, module, revision, dependency string, raw []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "http://"+localHost+"/api/analysis/"+module+"/upload", bytes.NewReader(raw))
	req.Header.Set("Origin", "http://"+localHost)
	req.Header.Set("X-CatchClaw-Session", "synthetic")
	req.Header.Set("X-CatchClaw-Revision", revision)
	req.Header.Set("X-CatchClaw-Dependency", dependency)
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	return res
}

func TestPortableOnlyPublishesAndComparesSafeFields(t *testing.T) {
	path := t.TempDir()
	s, err := newSession(path, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	raw := portable.Sample()
	res := updateAnalysis(h, "portable", "", raw)
	if res.Code != 200 || bytes.Contains(res.Body.Bytes(), []byte("DEMO_PRIVATE")) || !bytes.Contains(res.Body.Bytes(), []byte(`"pending":14`)) {
		t.Fatal("unexpected or unredacted projection")
	}
	w := s.read()
	p := w.analyses["portable"]
	if len(p.raw) != 0 || p.digest == evidence.HashBytes(raw) || p.digest == "" {
		t.Fatal("original export or its fingerprint was retained")
	}
	different := bytes.ReplaceAll(raw, []byte("DEMO_PRIVATE_INPUT"), []byte("ANOTHER_PRIVATE_MARKER"))
	if updateAnalysis(h, "portable", p.digest, different).Code != 200 || s.read().sequence != w.sequence {
		t.Fatal("excluded input changed public revision")
	}
	if updateAnalysis(h, "catalog", "", catalog.Sample()).Code != 200 {
		t.Fatal("catalog")
	}
	w = s.read()
	if _, ok := w.analyses["portable"]; ok {
		t.Fatal("stale projection survived new bindings")
	}
	if updateAnalysis(h, "portable", "", raw).Code != 409 {
		t.Fatal("silently used newer catalog")
	}
	dependency := w.analysisView("portable").Dependency
	if dependency == "" {
		t.Fatal("no dependency revision")
	}
	res = submitDependent(h, "portable", "", dependency, raw)
	if res.Code != 200 || !bytes.Contains(res.Body.Bytes(), []byte(`"mapped":10`)) || !bytes.Contains(res.Body.Bytes(), []byte(`"pending":4`)) {
		t.Fatal(res.Body)
	}
	past := s.read()
	changed := append(catalog.Sample(), ' ')
	if updateAnalysis(h, "catalog", dependency, changed).Code != 200 {
		t.Fatal("failed catalog update")
	}
	if _, ok := s.read().analyses["portable"]; ok {
		t.Fatal("catalog update retained crosswalk")
	}
	if _, err := s.saveAnalysis("portable", modules["portable"], w, past.analyses["portable"], principal{}); err == nil {
		t.Fatal("stale concurrent join committed")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(path, "workspace.db"))
	if err != nil || bytes.Contains(data, []byte("DEMO_PRIVATE")) || bytes.Contains(data, []byte(evidence.HashBytes(raw))) {
		t.Fatal("private export persisted")
	}
	again, err := newSession(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	if again.read().analysisView("portable").Report != nil || again.read().analysisView("catalog").Report == nil {
		t.Fatal("wrong state restored")
	}
}

func TestPortableCLIAndInactiveSource(t *testing.T) {
	var out bytes.Buffer
	if err := Run([]string{"--analyze", "portable", "--input", "../portable/sample.json"}, &out, io.Discard); err != nil ||
		!bytes.Contains(out.Bytes(), []byte(`"pending":14`)) || bytes.Contains(out.Bytes(), []byte("DEMO_PRIVATE")) {
		t.Fatal(err)
	}
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if protectedRequest(h, tokens["viewer"], "POST", "/api/analysis/portable/sample", "").Code != 403 {
		t.Fatal("viewer modified candidates")
	}
	if protectedRequest(h, tokens["operator"], "POST", "/api/analysis/portable/sample", "").Code != 200 {
		t.Fatal("operator blocked")
	}
	res := protectedRequest(h, tokens["viewer"], "GET", "/api/analysis/portable", "")
	if res.Code != 200 || bytes.Contains(res.Body.Bytes(), []byte("DEMO_PRIVATE")) {
		t.Fatal("unredacted viewer response")
	}
}
