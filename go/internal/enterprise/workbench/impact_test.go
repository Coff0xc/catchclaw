package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
)

func TestImpactAllScenariosAreIndependent(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	const route = "/api/analysis/impact"
	if res := request(h, "POST", route+"/sample"); res.Code != 200 {
		t.Fatal(res.Body)
	}
	original := s.read()
	for _, ex := range []struct {
		name                      string
		links, effects, delivered int
	}{
		{"default", 2, 2, 1}, {"missing", 0, 0, 0}, {"unbound", 0, 0, 0}, {"before-correction", 1, 1, 0},
		{"corrected", 2, 2, 1}, {"before-revocation", 2, 2, 1}, {"revoked", 0, 0, 0}, {"rebound", 0, 0, 0},
		{"conflict", 0, 0, 0}, {"no-receipt", 2, 0, 0}, {"no-transfer", 2, 2, 0},
	} {
		r := request(h, "GET", route+"/compare/"+ex.name)
		var view struct {
			Report  impact.Report `json:"report"`
			Related impactContext `json:"related"`
		}
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &view) != nil {
			t.Fatal(ex.name, r.Code)
		}
		v := view.Report.Summary
		if v.Linked != ex.links || v.Effects != ex.effects || v.Delivered != ex.delivered || view.Related.Workspace {
			t.Fatal(ex.name, v)
		}
		if ex.name == "revoked" && (view.Related.Delegation.Summary.Completed != 2 || view.Related.Delegation.Summary.Delivered != 1 || v.Called != 2) {
			t.Fatal("withdrawal erased original facts")
		}
	}
	if s.read().head != original.head || len(s.read().impactLinks()) != 0 {
		t.Fatal("counterfactual replaced current state")
	}
	var buf bytes.Buffer
	if Run([]string{"--analyze", "impact"}, &buf, io.Discard) != nil {
		t.Fatal("missing template")
	}
	file := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(file, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := Run([]string{"--analyze", "impact", "--input", file}, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(original.analyses["impact"].report)
	if err != nil || !bytes.Equal(bytes.TrimSpace(buf.Bytes()), raw) {
		t.Fatal("CLI and workbench differ")
	}
}

func TestImpactReliesOnBothExactSourceRevisions(t *testing.T) {
	for _, key := range []string{"catalog", "delegation"} {
		t.Run(key, func(t *testing.T) {
			dir := t.TempDir()
			s, err := newSession(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			h := s.handler(localHost)
			mapping, assets, actions, err := impact.Samples("default")
			if err != nil {
				t.Fatal(err)
			}
			if res := updateAnalysis(h, "impact", "", mapping); res.Code != 400 {
				t.Fatal("joined without sources")
			}
			if res := updateAnalysis(h, "catalog", "", assets); res.Code != 200 {
				t.Fatal(res.Body)
			}
			first := s.read().analysisView("impact").Dependency
			if first == "" || submitDependent(h, "impact", "", first, mapping).Code != 400 {
				t.Fatal("required both sources")
			}
			if res := updateAnalysis(h, "delegation", "", actions); res.Code != 200 {
				t.Fatal(res.Body)
			}
			w := s.read()
			rev := w.analysisView("impact").Dependency
			if rev == first || submitDependent(h, "impact", "", first, mapping).Code != 409 {
				t.Fatal("stale paired revision")
			}
			if res := submitDependent(h, "impact", "", rev, mapping); res.Code != 200 {
				t.Fatal(res.Body)
			}
			w = s.read()
			for _, module := range []string{"catalog", "delegation"} {
				if len(w.analysisView(module).ImpactLinks) != 2 {
					t.Fatal("missing reverse link", module)
				}
			}
			active := w.analyses["impact"]
			if active.raw != nil || active.related == nil || !active.related.Workspace {
				t.Fatal("mapping context")
			}
			// Identical facts from a separate bundle must not keep workspace links.
			if r := submitDependent(h, "impact", active.digest, rev, modules["impact"].sample()); r.Code != 200 || len(s.read().impactLinks()) != 0 {
				t.Fatal("standalone leaked a join")
			}
			if r := submitDependent(h, "impact", s.read().analyses["impact"].digest, rev, mapping); r.Code != 200 {
				t.Fatal(r.Body)
			}
			old := w.analyses[key]
			if r := updateAnalysis(h, key, old.digest, append(bytes.Clone(old.raw), ' ')); r.Code != 200 {
				t.Fatal(r.Body)
			}
			if s.read().analyses["impact"].report != nil || len(s.read().impactLinks()) != 0 || s.read().analysisView("impact").Dependency == rev {
				t.Fatal("stale after", key)
			}
			if err := s.close(); err != nil {
				t.Fatal(err)
			}
			again, err := newSession(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			defer again.close()
			if len(again.read().impactLinks()) != 0 || len(again.read().analyses) != 2 {
				t.Fatal("restored stale links")
			}
		})
	}
}

func TestImpactTemplatesAndScope(t *testing.T) {
	p, tokens := makePolicy(t)
	s, err := newSession("", p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	const route = "/api/analysis/impact"
	if protectedRequest(h, tokens["operator"], "GET", route+"/sample", "").Code != 200 || protectedRequest(h, tokens["viewer"], "GET", route+"/compare/default", "").Code != 403 {
		t.Fatal("template permissions")
	}
	for _, raw := range []string{"{}", "[]", `{"schema":"catchclaw.impact-bundle/v1"}`, `{"schema":"catchclaw.impact-bundle/v1","mapping":{},"extra":true}`} {
		if protectedRequest(h, tokens["operator"], "POST", route+"/upload", raw).Code != 400 {
			t.Fatal(raw)
		}
	}
}
