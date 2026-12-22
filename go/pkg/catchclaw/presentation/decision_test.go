package presentation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
)

func TestDecisionFactsIgnoreHistoricalExplanationAndKeepReferences(t *testing.T) {
	profile := acceptance.Profile{
		ProfileID: "profile-example",
		Decision: acceptance.Decision{
			Outcome: acceptance.OutcomeHold,
			Reasons: []string{"Original explanation"},
			Blockers: []acceptance.Blocker{{
				Rule: "verified_evidence_required", ClaimID: "approval", Severity: "critical", Detail: "Original detail",
			}},
		},
		Receipts: []acceptance.Receipt{{
			ClaimID: "approval", EvidenceIDs: []string{"ev_example"},
		}},
	}
	facts := FromDecision(profile, profile.Decision)
	before, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	profile.Decision.Reasons[0] = "不同的说明"
	profile.Decision.Blockers[0].Detail = "不同的详细说明"
	after, err := json.Marshal(FromDecision(profile, profile.Decision))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("display text changed the machine decision facts")
	}
	for _, required := range []string{
		`"schema":"catchclaw.decision-facts/v1"`,
		`"reason_code":"RELEASE_DECISION"`,
		`"reason_code":"RELEASE_BLOCKER"`,
		`"params":{"rule":"verified_evidence_required","claim_id":"approval","severity":"critical"}`,
		`"evidence_refs":["ev_example"]`,
	} {
		if !strings.Contains(string(before), required) {
			t.Fatalf("decision facts lack %s: %s", required, before)
		}
	}
	facts.Messages[1].EvidenceRefs[0] = "alternate"
	if profile.Receipts[0].EvidenceIDs[0] != "ev_example" {
		t.Fatal("decision sidecar shares mutable evidence references with profile")
	}
}
