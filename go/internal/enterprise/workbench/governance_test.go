package workbench

import (
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/governance"
)

func TestGovernanceOfflineAndWorkbench(t *testing.T) {
	scenarios := []string{"default", "unsigned", "rejected", "expired", "invalid-signature", "actor-change", "scope-change", "evidence-change", "group-change", "release-change", "decision-change", "due-change", "revoked", "premature", "late-review", "owner-change", "provider-change", "purpose-change", "policy-change", "incomplete"}
	checkOfflineModule(t, "governance", governance.Evaluate, scenarios, 1, 0, func(scenario string, r governance.Report) {
		var row triageRow
		governanceSignals(r, func(v triageRow) { row = v })
		if row.CaseID != "" || row.Owner != r.Release.OwnerRef || row.Group == "risk" || row.Label == nil || row.Label.EN == "" || row.Label.ZH == "" {
			t.Fatal("invalid human review")
		}
		if (r.State == "recorded") != (row.Group == "monitor") {
			t.Fatal("unapproved record accepted")
		}
		switch scenario {
		case "default":
			if r.Summary.UnknownGroups != 1 || r.Summary.ControlFailed != 1 || r.Summary.BusinessBlocked != 1 || r.Decision == nil {
				t.Fatal("omitted impact")
			}
		case "actor-change", "scope-change", "premature":
			if r.SignatureState != "trusted" || r.Decision != nil || r.State != "invalid" {
				t.Fatal("signature promoted a disposition")
			}
		case "revoked":
			if len(r.Groups)+len(r.Impacts) != 0 || r.Decision != nil || r.State != "blocked" {
				t.Fatal("source revocation ignored")
			}
		case "release-change", "due-change", "expired", "policy-change", "owner-change":
			if row.Group == "monitor" {
				t.Fatal("old review hid change")
			}
		}
	})
}
func TestGovernanceUsesOnlyMatchingActiveRegression(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	for _, name := range []string{"regression", "governance"} {
		if v := request(h, "POST", "/api/analysis/"+name+"/sample"); v.Code != 200 {
			t.Fatal(name, v.Body)
		}
	}
	w := s.read()
	if w.analysisPair("governance") == nil || w.analysisPair("regression") == nil {
		t.Fatal("same reviewed evidence missing")
	}
	for _, scenario := range []string{"release-change", "revoked"} {
		raw, err := governance.Scenario(scenario)
		if err != nil {
			t.Fatal(err)
		}
		if v := updateAnalysis(h, "governance", s.read().analyses["governance"].digest, raw); v.Code != 200 {
			t.Fatal(v.Body)
		}
		if s.read().analysisPair("regression") != nil {
			t.Fatal("linked incompatible evidence", scenario)
		}
	}
}
