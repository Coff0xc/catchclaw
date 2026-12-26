package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/priority"
)

func postPriority(h http.Handler, token, revision, dependency string, raw []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "http://"+localHost+"/api/analysis/priority/upload", bytes.NewReader(raw))
	r.Header.Set("Origin", "http://"+localHost)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("X-CatchClaw-Session", "synthetic")
	r.Header.Set("X-CatchClaw-Revision", revision)
	r.Header.Set("X-CatchClaw-Dependency", dependency)
	res := httptest.NewRecorder()
	h.ServeHTTP(res, r)
	return res
}

func TestPriorityHTTPAndCLI(t *testing.T) {
	dir := t.TempDir()
	policy, tokens := makePolicy(t)
	s, err := newSession(dir, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s != nil {
			_ = s.close()
		}
	})
	h := s.handler(localHost)
	get := func(role, path string) *httptest.ResponseRecorder {
		return protectedRequest(h, tokens[role], "GET", path, "")
	}
	const template = "/api/priority/template"
	if res := get("operator", template); res.Code != http.StatusConflict {
		t.Fatal("template without cases", res.Code)
	}
	if res := protectedRequest(h, tokens["operator"], "POST", "/api/sample", ""); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	original := s.read()
	prior := original.triage(triageFilter{})
	if original.priorityReport() != nil || prior.Cases != 13 {
		t.Fatal("unexpected prior priority state")
	}
	id := subjectID(t, s, "mcp-unknown")
	for _, path := range []string{template, template + "/" + id} {
		for _, role := range []string{"viewer", "reviewer"} {
			if r := get(role, path); r.Code != http.StatusForbidden {
				t.Fatal("exposed template", role, r.Code)
			}
		}
		if r := get("operator", path); r.Code != http.StatusOK || !strings.Contains(r.Header().Get("Content-Disposition"), "priority-context.json") || strings.Contains(r.Body.String(), tokens["operator"]) {
			t.Fatal("operator template", r.Code)
		}
	}
	editable := get("operator", template+"/"+id)
	var in priorityInput
	if json.Unmarshal(editable.Body.Bytes(), &in) != nil || len(in.Contexts) != 13 || len(in.Reports) > 0 {
		t.Fatal("unbound or overbroad template")
	}
	for i, v := range in.Contexts {
		if v.Binding.CaseID == id {
			in.Contexts[i].Sensitivity = "restricted"
			in.Contexts[i].Source = priority.Source{ID: "inventory-level", Authority: "local-risk-team", Evidence: "sensitive-scope-1"}
		}
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	dep := original.priorityRevision()
	if dep == "" || dep != original.analysisView("priority").Dependency {
		t.Fatal("missing case precondition")
	}
	if r := postPriority(h, tokens["viewer"], "", dep, raw); r.Code != http.StatusForbidden {
		t.Fatal("viewer import", r.Code)
	}
	if r := postPriority(h, tokens["operator"], "", "", raw); r.Code != http.StatusConflict {
		t.Fatal("stale write", r.Code)
	}
	if r := postPriority(h, tokens["operator"], "", dep, raw); r.Code != http.StatusOK {
		t.Fatal("operator import", r.Code, r.Body)
	}
	current := s.read()
	if d := current.priorityFor(*current.byID[id]); d == nil || d.Lane != "verify_urgent" || d.Owner != current.byID[id].Owner {
		t.Fatal("missing urgent verification", d)
	}
	if r := postPriority(h, tokens["operator"], current.analyses["priority"].digest, dep, priorityFixture(t, "default")); r.Code != http.StatusOK {
		t.Fatal("sample import", r.Code, r.Body)
	}
	current = s.read()
	if r := postPriority(h, tokens["operator"], current.analyses["priority"].digest, dep, priorityFixture(t, "duplicate")); r.Code != http.StatusOK || s.read().head != current.head {
		t.Fatal("duplicate created new work", r.Code)
	}
	if !reflect.DeepEqual(original.Workspace, current.Workspace) || !reflect.DeepEqual(original.assignments, current.assignments) || current.analyses["priority"].raw != nil {
		t.Fatal("priority replaced original reports or retained the upload")
	}
	var items struct {
		Cases   int `json:"cases"`
		Signals int `json:"signals"`
		Rows    []struct {
			CaseID   string             `json:"case_id"`
			Owner    string             `json:"owner"`
			Decision string             `json:"decision"`
			Priority *priority.Decision `json:"priority"`
		} `json:"rows"`
	}
	triage := get("viewer", "/api/triage")
	if triage.Code != 200 || json.Unmarshal(triage.Body.Bytes(), &items) != nil || items.Cases != prior.Cases || items.Signals != prior.Signals || len(items.Rows) != len(prior.Rows) {
		t.Fatal("altered triage counts", triage.Code)
	}
	for _, sensitive := range []string{"isolation-readback-2", "demo-data-steward", "source_id", "observation_ref"} {
		if strings.Contains(triage.Body.String(), sensitive) {
			t.Fatal("viewer received original source", sensitive)
		}
	}
	positions := map[string]int{}
	for i, row := range items.Rows {
		c := current.byID[row.CaseID]
		if c == nil || row.Priority == nil || c.Owner != row.Owner || c.Decision != row.Decision || row.Priority.Owner != row.Owner {
			t.Fatal("rewritten case", row)
		}
		positions[c.Subject] = i
	}
	if positions["mcp-live"] >= positions["mcp-unknown"] || positions["mcp-unknown"] >= positions["mcp-secondary"] {
		t.Fatal("priorities not reflected in the unified queue", positions)
	}
	cli := filepath.Join(t.TempDir(), "priority.json")
	var buf bytes.Buffer
	if err := Run([]string{"--analyze", "priority"}, &buf, io.Discard); err != nil || os.WriteFile(cli, buf.Bytes(), 0600) != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := Run([]string{"--analyze", "priority", "--input", cli}, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	var view struct {
		Report priority.Report `json:"report"`
	}
	r := get("viewer", "/api/analysis/priority")
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &view) != nil {
		t.Fatal("viewer projection", r.Code)
	}
	want, _ := json.Marshal(view.Report)
	if !bytes.Equal(want, bytes.TrimSpace(buf.Bytes())) || s.read().head != current.head {
		t.Fatal("CLI and web projections differ or read changed journal")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, policy)
	if err != nil {
		t.Fatal(err)
	}
	restored := s.read()
	if restored.priorityReport() != nil || restored.head != current.head || !reflect.DeepEqual(restored.triage(triageFilter{}).Rows, prior.Rows) {
		t.Fatal("priority persisted or fallback order changed")
	}
}
