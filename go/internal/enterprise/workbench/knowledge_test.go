package workbench

import (
	"bytes"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/knowledge"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestKnowledgeOfflineAndWorkbench(t *testing.T) {
	scenarios := []string{"default", "allowed", "reachable-only", "before-revocation", "after-revocation", "wrong-subject", "expired-memory", "cross-team", "cross-region", "interrupted", "conflict", "repaired", "recurrence", "stale-index", "classification-change", "unconfirmed-delete", "fallback-allowed", "revoked-after-read", "version-change", "wrong-model", "fallback-early"}
	checkOfflineModule(t, "knowledge", knowledge.Evaluate, scenarios, 9, 3, func(scenario string, r knowledge.Report) {
		var rows []triageRow
		knowledgeSignals(r, func(v triageRow) { rows = append(rows, v) })
		for _, v := range rows {
			if v.Owner == "" || v.TargetID == "" || v.Label == nil || v.Label.EN == "" || v.Label.ZH == "" || v.CaseID != "" || v.Reason == "" || !strings.HasPrefix(v.TargetID, "call.") {
				t.Fatal("incomplete or fabricated item", scenario, v)
			}
		}
		switch scenario {
		case "default":
			if len(rows) != 9 || r.Summary.Violations != 7 || r.Summary.Verified != 5 || r.Summary.Pending != 3 || r.Summary.Delivered != 11 || r.Summary.Reopened != 1 {
				t.Fatal("scoped sample", r.Summary, len(rows))
			}
		case "repaired":
			if len(rows) != 0 || r.Summary.Violations != 1 || r.Summary.Repaired != 1 {
				t.Fatal("historical risk must remain separate", r.Summary)
			}
			first, cleanup := r.Findings[0], r.Findings[len(r.Findings)-1]
			prior := slices.IndexFunc(first.Trace, func(observation knowledge.Observation) bool {
				return observation.Role == "memory" && observation.State == "retained"
			})
			if prior < 0 || !slices.Contains(cleanup.Evidence, first.Trace[prior].EvidenceRef) ||
				!slices.ContainsFunc(cleanup.Trace, func(observation knowledge.Observation) bool {
					return observation.Role == "memory" && observation.State == "retained" && observation.EvidenceRef == first.Trace[prior].EvidenceRef
				}) {
				t.Fatal("workbench cleanup report lost the prior retained copy citation")
			}
		case "recurrence":
			if len(rows) != 1 || rows[0].Group != "risk" || rows[0].TargetID != "call."+r.Findings[len(r.Findings)-1].CallID {
				t.Fatal("lost recurrence", rows)
			}
		case "before-revocation", "allowed", "reachable-only", "fallback-allowed":
			if len(rows) != 0 {
				t.Fatal("unexpected follow-up", scenario, rows)
			}
		case "conflict", "interrupted", "stale-index", "fallback-early":
			if len(rows) != 1 || rows[0].Group != "incomplete" {
				t.Fatal("gap lost", scenario, rows)
			}
		case "revoked-after-read":
			if len(rows) != 1 || rows[0].Group != "risk" || r.Findings[0].EventDecision != "verified" {
				t.Fatal("historical authorization changed", rows)
			}
		default:
			if len(rows) == 0 || rows[0].Group != "risk" {
				t.Fatal("risk lost", scenario, rows)
			}
		}
	})
}

func TestKnowledgeSameNameDifferentScope(t *testing.T) {
	raw, err := knowledge.Scenario("other-tenant")
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := knowledge.Evaluate(raw)
	if err != nil || foreign.Summary.Violations != 1 {
		t.Fatal("foreign sample", err)
	}
	local, err := knowledge.Evaluate(knowledge.Sample())
	if err != nil || local.TenantID == foreign.TenantID || local.Findings[0].DisplayName != foreign.Findings[0].DisplayName {
		t.Fatal("expected same name in distinct scopes")
	}
	policy, tokens := makePolicy(t)
	s, err := newSession("", policy)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	path := "/api/analysis/knowledge"
	if got := protectedRequest(h, tokens["operator"], "POST", path+"/sample", ""); got.Code != http.StatusOK {
		t.Fatal("publish", got.Code)
	}
	before := s.read().head
	if got := protectedRequest(h, tokens["operator"], "GET", path+"/compare/other-tenant", ""); got.Code != http.StatusForbidden {
		t.Fatal("wrong tenant comparison", got.Code)
	}
	if got := protectedRequest(h, tokens["operator"], "POST", path+"/upload", string(raw)); got.Code != http.StatusConflict || s.read().head != before {
		t.Fatal("missing revision must not overwrite a published input", got.Code)
	}
	req := httptest.NewRequest("POST", "http://"+localHost+path+"/upload", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+tokens["operator"])
	req.Header.Set("Origin", "http://"+localHost)
	req.Header.Set("X-CatchClaw-Session", "synthetic")
	req.Header.Set("X-CatchClaw-Revision", s.read().analyses["knowledge"].digest)
	got := httptest.NewRecorder()
	h.ServeHTTP(got, req)
	if got.Code != http.StatusForbidden || s.read().head != before {
		t.Fatal("wrong tenant published", got.Code)
	}
}
