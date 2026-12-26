package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/priority"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func priorityFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := priorityScenario(name)
	if err != nil {
		t.Fatal(name, err)
	}
	return raw
}

func priorityDecision(t *testing.T, r priority.Report, subject string) priority.Decision {
	t.Helper()
	for _, d := range r.Decisions {
		if d.Subject == subject {
			return d
		}
	}
	t.Fatalf("missing %s in priority report", subject)
	return priority.Decision{}
}

func TestPriorityScenarios(t *testing.T) {
	reports := map[string]priority.Report{}
	for _, name := range []string{"default", "missing", "revoked", "expired", "duplicate", "self-reported", "refund", "refund-no-ledger", "shared-mcp", "discovery", "upgrade", "rollback"} {
		raw := priorityFixture(t, name)
		a, err := priorityModule().evaluate(raw, snapshot{})
		if err != nil {
			t.Fatal(name, err)
		}
		r := a.report.(priorityView).Report
		reports[name] = r
		body, err := json.Marshal(r)
		if err != nil || bytes.Contains(body, []byte("isolation-readback")) || bytes.Contains(body, []byte("classification-")) ||
			bytes.Contains(body, []byte("owner_ref")) || bytes.Contains(body, []byte("source_run_ref")) {
			t.Fatal(name, "unredacted priority response")
		}
		for i, d := range r.Decisions {
			if len(d.Reasons) == 0 || len(d.EvidenceRefs) == 0 || d.Rank == 0 || i > 0 && r.Decisions[i-1].Rank > d.Rank {
				t.Fatal(name, "unexplained or unordered decision", d)
			}
			if d.Subject == "mcp-secondary" || d.Subject == "mcp-live" || d.Subject == "mcp-unknown" || d.Subject == "T-17" {
				t.Logf("%s %s %s %s rank=%d control=%s consequence=%s gaps=%v", name, d.Subject, d.Risk, d.Lane, d.Rank, d.Control, d.Consequence, d.Gaps)
			}
		}
	}
	if len(reports["default"].Decisions) != 13 {
		t.Fatal("expected all native external cases")
	}
	for _, pair := range [][2]string{{"duplicate", "default"}, {"rollback", "shared-mcp"}} {
		a, _ := json.Marshal(reports[pair[0]])
		b, _ := json.Marshal(reports[pair[1]])
		if !bytes.Equal(a, b) {
			t.Fatal("unexpected decision change", pair)
		}
	}
	for _, name := range []string{"default", "shared-mcp"} {
		r := reports[name]
		d := priorityDecision(t, r, "mcp-live")
		if d.Risk != "confirmed" || d.Rank != 1 || d.Lane != "respond" || d.Consequence != "unknown" || !slices.Contains(d.Reasons, "risk_recurred") {
			t.Fatal(d)
		}
		d = priorityDecision(t, r, "mcp-unknown")
		if d.Risk != "unknown" || d.Lane != "verify_urgent" || d.Rank != 2 || !slices.Contains(d.Gaps, "runtime_incomplete") {
			t.Fatal(d)
		}
		d = priorityDecision(t, r, "mcp-secondary")
		if d.Risk != "confirmed" || d.Lane != "respond" || d.Rank != 3 || d.Control != "verified" || d.Owner != "owner-mcp-secondary" {
			t.Fatal(d)
		}
	}
	if d := priorityDecision(t, reports["upgrade"], "mcp-live"); d.Risk != "clear" || d.Lane != "review" {
		t.Fatal(d)
	}
	if d := priorityDecision(t, reports["discovery"], "mcp-live"); d.Rank != 2 || d.Risk != "confirmed" {
		t.Fatal(d)
	}
	for name, state := range map[string]string{"missing": "none", "expired": "expired", "revoked": "revoked", "self-reported": "unverified"} {
		d := priorityDecision(t, reports[name], "mcp-secondary")
		if d.Risk != "confirmed" || d.Rank != 2 || d.Control != state {
			t.Fatal(name, d)
		}
	}
	d := priorityDecision(t, reports["refund"], "T-17")
	no := priorityDecision(t, reports["refund-no-ledger"], "T-17")
	if d.CaseID != no.CaseID || d.Risk != "confirmed" || no.Risk != d.Risk || d.Rank != 1 || no.Rank != 2 || d.Consequence != "confirmed" || no.Consequence != "unknown" {
		t.Fatal(d, no)
	}
}

func TestPriorityBoundTemplateAndRefresh(t *testing.T) {
	files, err := demoAdvisoryFiles()
	if err != nil {
		t.Fatal(err)
	}
	w, err := (snapshot{}).merge(files[:1])
	if err != nil {
		t.Fatal(err)
	}
	s := &session{current: w}
	id := subjectID(t, s, "mcp-live")
	url := "http://" + localHost + "/api/priority/template/" + id
	res := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, url, nil)
	req.SetPathValue("id", id)
	s.priorityTemplate(res, req)
	var input priorityInput
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &input) != nil || len(input.Contexts) != len(w.Cases) || len(input.Reports) != 0 {
		t.Fatal("missing current context template", res.Code)
	}
	for _, private := range []string{"reports", "owner-", "source_run_ref", "authority-token", "observation_ref", "findings", "control_id"} {
		if strings.Contains(res.Body.String(), private) {
			t.Fatal("template included", private)
		}
	}
	for i, c := range input.Contexts {
		if c.Sensitivity != "unknown" || c.Criticality != "unknown" || c.Control != nil || c.Source != (priority.Source{}) {
			t.Fatal(c)
		}
		if c.Binding.CaseID == id {
			input.Contexts[i].Sensitivity = "restricted"
			input.Contexts[i].Source = priority.Source{ID: "steward-report", Authority: "classification-board", Evidence: "demo-1"}
		}
	}
	raw, _ := json.Marshal(input)
	if _, err := evaluatePriorities(raw, snapshot{}); err == nil {
		t.Fatal("used unanchored context")
	}
	v, err := evaluatePriorities(raw, w)
	if err != nil || v.bindInput(priorityModule(), raw) != nil || len(v.raw) != 0 {
		t.Fatal("context rejected or raw input retained", err)
	}
	w.analyses = map[string]analysis{"priority": v}
	d := w.priorityFor(*w.byID[id])
	if d == nil || d.Sensitivity != "restricted" || d.Rank != 2 || d.Owner != w.byID[id].Owner {
		t.Fatal(d)
	}
	duplicate, err := w.merge(files[:1])
	if err != nil || duplicate.priorityRevision() != w.priorityRevision() || duplicate.priorityFor(*duplicate.byID[id]) == nil {
		t.Fatal(err, "re-import invalidated a current priority")
	}
	for _, stop := range []int{2, 3} {
		next, err := w.merge(files[1:stop])
		if err != nil || next.priorityRevision() == w.priorityRevision() || next.priorityFor(*next.byID[id]) != nil || next.priorityFor(*w.byID[id]) != nil {
			t.Fatal(err, "new evidence reused an old priority")
		}
		if r := next.priorityReport(); r == nil || len(r.Decisions) != len(w.Cases)-1 {
			t.Fatal("invalid report after late evidence", r)
		}
		if _, err := evaluatePriorities(raw, next); err == nil {
			t.Fatal("accepted stale binding")
		}
	}
	if w.priorityFor(*w.byID[id]) == nil {
		t.Fatal("mutated old snapshot")
	}
}

func TestPriorityRejectsCallerConclusions(t *testing.T) {
	raw := priorityFixture(t, "default")
	for _, field := range []string{"owner", "risk", "consequence", "rank", "lane", "gaps", "evidence_refs", "case_id", "schema", "SCHEMA"} {
		changed := append([]byte(`{"`+field+`":"claim",`), raw[1:]...)
		if _, err := evaluatePriorities(changed, snapshot{}); err == nil {
			t.Fatal("accepted", field)
		}
	}
	var in priorityInput
	if json.Unmarshal(raw, &in) != nil {
		t.Fatal("fixture")
	}
	in.Scope.Region = "other"
	if edited, _ := json.Marshal(in); len(edited) == 0 {
		t.Fatal("empty input")
	} else if _, err := evaluatePriorities(edited, snapshot{}); err == nil {
		t.Fatal("cross-scope baseline")
	}
	if _, err := priorityScenario("other"); err == nil {
		t.Fatal("unknown scenario")
	}
}

func TestPriorityLedgerNeedsCorroboration(t *testing.T) {
	raw, err := samples.ReadFile("sample/refund-behavior.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*verification.BehaviorReport){
		func(r *verification.BehaviorReport) { r.Findings = nil },
		func(r *verification.BehaviorReport) { r.Findings[0].Evidence = "missing" },
		func(r *verification.BehaviorReport) { r.Coverage[3].SourceID = r.Coverage[2].SourceID },
		func(r *verification.BehaviorReport) { r.Coverage[3].RunRefs = r.Coverage[2].RunRefs },
		func(r *verification.BehaviorReport) { r.Coverage[3].LastComplete = nil },
		func(r *verification.BehaviorReport) { r.Coverage[3].WindowStart = &r.At },
		func(r *verification.BehaviorReport) { r.Coverage[0].SourceID = r.Coverage[3].SourceID },
		func(r *verification.BehaviorReport) { r.TransactionCount = 0 },
		func(r *verification.BehaviorReport) { r.Rules = "unknown" },
		func(r *verification.BehaviorReport) { r.ConfirmedEffects[1].Status = "failed" },
		func(r *verification.BehaviorReport) { r.ConfirmedEffects[1].AttemptID = "other" },
		func(r *verification.BehaviorReport) {
			r.ConfirmedEffects[1].Citations[0].ObservationRef = evidence.HashBytes(nil)
		},
		func(r *verification.BehaviorReport) {
			r.ConfirmedEffects = append(r.ConfirmedEffects, r.ConfirmedEffects[1])
		},
		func(r *verification.BehaviorReport) {
			r.UnresolvedEffects = append(r.UnresolvedEffects, r.ConfirmedEffects[1])
		},
		func(r *verification.BehaviorReport) { r.Timeline = r.Timeline[:len(r.Timeline)-1] },
	} {
		var r verification.BehaviorReport
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		if _, _, refs := priorityBehavior(r); len(refs) != 1 {
			t.Fatal("missing confirmed reference")
		}
		change(&r)
		if _, _, refs := priorityBehavior(r); len(refs) != 0 {
			t.Fatal("unattributed business outcome")
		}
	}
}
