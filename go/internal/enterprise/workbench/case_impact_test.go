package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/caseimpact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
)

func projectedCases(t *testing.T) snapshot {
	t.Helper()
	files, inputs, err := caseImpactExercise()
	if err != nil {
		t.Fatal(err)
	}
	w, err := caseImpactSnapshot(files, inputs["catalog"], inputs["delegation"])
	if err != nil {
		t.Fatal(err)
	}
	r, err := resolveImpact(inputs["impact"], w)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.bindInput(impactModule(), inputs["impact"]); err != nil {
		t.Fatal(err)
	}
	w.analyses["impact"] = r
	return w
}

func TestCaseImpactCLI(t *testing.T) {
	w := projectedCases(t)
	r := w.analyses["impact"]
	if len(w.Cases) != 2 || len(w.Artifacts) != 4 || r.caseImpact == nil || r.raw != nil || len(w.impactLinks()) != 2 {
		t.Fatal("expected two isolated contexts")
	}
	for _, c := range w.Cases {
		v := w.caseContext(c.ID)
		if v == nil || v.State != "linked" || v.Summary != (impact.Summary{Configured: 2, Observed: 1, Called: 2, Linked: 2, Effects: 2, Delivered: 1}) {
			t.Fatal(c.Kind, v)
		}
		if v.Revision == "" || v.OwnerRef != c.Owner || v.CaseID != c.ID || len(v.Links) != 2 || v.DeploymentID != "mcp-live" ||
			v.Links[0].TransferID != "delivery-0" || v.Links[1].TransferID != "" || !v.CaseAt.Equal(c.Events[0].At) {
			t.Fatal("claims crossed cases or calls")
		}
	}
	var buf bytes.Buffer
	if err := Run([]string{"--analyze", "case-impact"}, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(buf.Bytes()), bytes.TrimSpace(caseImpactTemplate())) {
		t.Fatal("template changed")
	}
	file := filepath.Join(t.TempDir(), "isolated.json")
	if err := os.WriteFile(file, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := Run([]string{"--analyze", "case-impact", "--input", file}, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(r.caseImpact.Report)
	if err != nil || !bytes.Equal(bytes.TrimSpace(buf.Bytes()), want) {
		t.Fatal("CLI and interactive case comparison differ")
	}
}

func TestCaseImpactViewerAndRestart(t *testing.T) {
	path, tokens := makePolicy(t)
	dir := t.TempDir()
	s, err := newSession(dir, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s != nil {
			_ = s.close()
		}
	})
	var plan guidedPlan
	for _, e := range s.exercises(s.read()) {
		if e.ID == "mcp" {
			plan = e
		}
	}
	if plan.ID == "" {
		t.Fatal("missing opt-in exercise")
	}
	h := s.handler(localHost)
	run := func(role string) int {
		return protectedRequest(h, tokens[role], "POST", "/api/exercises/mcp", exerciseBody(plan)).Code
	}
	if run("viewer") != 403 || run("operator") != 200 {
		t.Fatal("profile authorization")
	}
	w := s.read()
	if run("operator") != 409 || s.read().head != w.head || len(w.Cases) != 2 {
		t.Fatal("profile replaced current work")
	}
	for _, c := range w.Cases {
		get := func(role string) json.RawMessage {
			res := protectedRequest(h, tokens[role], "GET", "/api/cases/"+c.ID, "")
			var body struct {
				Impact json.RawMessage `json:"business_impact"`
			}
			if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &body) != nil || body.Impact == nil {
				t.Fatal("missing case context", role, res.Code)
			}
			return body.Impact
		}
		v := w.caseContext(c.ID)
		var full caseimpact.View
		if v == nil || json.Unmarshal(get("operator"), &full) != nil || !reflect.DeepEqual(full, caseimpact.View(*v)) || full.Summary.Linked != 2 {
			t.Fatal("incomplete analyst view")
		}
		var viewer map[string]json.RawMessage
		data := get("viewer")
		if json.Unmarshal(data, &viewer) != nil || len(viewer) != 3 || viewer["state"] == nil || viewer["next"] == nil || viewer["summary"] == nil ||
			bytes.Contains(data, []byte("call-")) || bytes.Contains(data, []byte(v.OwnerRef)) || bytes.Contains(data, []byte(v.DeploymentID)) {
			t.Fatal("viewer got private fields")
		}
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, path)
	if err != nil {
		t.Fatal(err)
	}
	now := s.read()
	if now.head != w.head || !reflect.DeepEqual(w.summaries, now.summaries) || len(now.impactLinks()) != 0 {
		t.Fatal("restart mutated history or retained temporary links")
	}
	for _, c := range w.Cases {
		v := now.caseContext(c.ID)
		if v == nil || v.State != "unconfirmed" || v.Summary.Linked != 0 || len(v.Links) != 0 || v.Summary.Effects != 0 {
			t.Fatal("reused temporary proof after restart")
		}
	}
}
