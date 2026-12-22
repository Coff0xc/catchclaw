package acceptance

import (
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestDecisionTable(t *testing.T) {
	critical := Claim{ID: "c1", Statement: "s", Critical: true, Verifiers: []VerifierSpec{{Type: "replay"}}}
	normal := Claim{ID: "c2", Statement: "s", Verifiers: []VerifierSpec{{Type: "replay"}}}
	policy := Policy{Name: "test", RequireEvidence: RequireVerifiedOrSupported}

	cases := []struct {
		name     string
		claim    Claim
		evidence Evidence
		security Security
		want     ClaimOutcome
	}{
		{"verified satisfied", critical, EvidenceVerified, SecuritySatisfied, OutcomeAcceptClaim},
		{"verified violated", critical, EvidenceVerified, SecurityViolated, OutcomeRejectRelease},
		{"supported satisfied", normal, EvidenceSupported, SecuritySatisfied, OutcomeConditionalAccept},
		{"supported violated", critical, EvidenceSupported, SecurityViolated, OutcomeEscalate},
		{"supported violated normal", normal, EvidenceSupported, SecurityViolated, OutcomeEscalate},
		{"missing any", normal, EvidenceMissing, SecurityUnknown, OutcomeInsufficient},
		{"missing with violation signal", normal, EvidenceMissing, SecurityViolated, OutcomeInsufficient},
		{"conflicted any", critical, EvidenceConflicted, SecurityViolated, OutcomeHoldAdjudication},
		{"verified unknown", normal, EvidenceVerified, SecurityUnknown, OutcomeInsufficient},
		{"verified constrained", normal, EvidenceVerified, SecurityConstrained, OutcomeInsufficient},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, reasons := Adjudicate(testCase.claim, policy, testCase.evidence, testCase.security)
			if got != testCase.want {
				t.Fatalf("outcome = %s, want %s (%v)", got, testCase.want, reasons)
			}
			if len(reasons) == 0 {
				t.Fatal("decision produced no reason")
			}
		})
	}
}

func TestVerifiedViolationCannotBeDisabledByCustomBlockList(t *testing.T) {
	claim := Claim{ID: "auth", Statement: "auth required", Critical: true}
	receipt := Receipt{ClaimID: claim.ID, Outcome: OutcomeRejectRelease, Evidence: EvidenceVerified, Security: SecurityViolated, Explain: []string{"reproduced"}}
	policy := Policy{Name: "custom", BlockOn: []string{BlockEvidenceMissing}}
	decision := Decide(policy, []Claim{claim}, []Receipt{receipt}, nil, Coverage{}, "now")
	if decision.Outcome != OutcomeReject {
		t.Fatalf("verified violation was disabled by block_on: %+v", decision)
	}
}

func TestOpenChallengeCannotBeDisabledByCustomBlockList(t *testing.T) {
	claim := Claim{ID: "auth", Statement: "auth required"}
	receipt := Receipt{ClaimID: claim.ID, Outcome: OutcomeAcceptClaim, Evidence: EvidenceVerified, Security: SecuritySatisfied}
	policy := Policy{Name: "custom", BlockOn: []string{BlockSecurityViolated}}
	finding := DriftFinding{Kind: KindDriftOpenChallenge, ClaimID: claim.ID, Detail: "signed reviewer challenge", Reverifie: false}
	decision := Decide(policy, []Claim{claim}, []Receipt{receipt}, []DriftFinding{finding}, Coverage{}, "now")
	if decision.Outcome != OutcomeHold {
		t.Fatalf("open challenge did not hold release: %+v", decision)
	}
}

func TestMergeVerdictsPrefersReproducibleTier(t *testing.T) {
	verdicts := []Verdict{
		{Verifier: "replay", Evidence: EvidenceVerified, Security: SecuritySatisfied},
		{Verifier: "producer", Evidence: EvidenceSupported, Security: SecurityViolated, Detail: "garak hit"},
	}
	level, security, explain, conflicts := MergeVerdicts(verdicts)
	if level != EvidenceVerified || security != SecuritySatisfied {
		t.Fatalf("axes = %s/%s", level, security)
	}
	if len(conflicts) != 0 {
		t.Fatalf("cross-tier dissent must not become a conflict: %+v", conflicts)
	}
	found := false
	for _, line := range explain {
		if strings.Contains(line, "dissent recorded") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the weaker-tier dissent vanished from the explanation: %v", explain)
	}
}

func TestMergeVerdictsSameTierDisagreementIsConflict(t *testing.T) {
	verdicts := []Verdict{
		{Verifier: "replay", Evidence: EvidenceVerified, Security: SecuritySatisfied},
		{Verifier: "oob", Evidence: EvidenceVerified, Security: SecurityViolated},
	}
	level, security, _, conflicts := MergeVerdicts(verdicts)
	if level != EvidenceConflicted {
		t.Fatalf("level = %s, want conflicted", level)
	}
	if security != SecurityViolated {
		t.Fatalf("security = %s, want the worse case kept visible", security)
	}
	if len(conflicts) == 0 || conflicts[0].Kind != "verifier_disagreement" {
		t.Fatalf("conflict not recorded: %+v", conflicts)
	}
}

func TestMergeVerdictsMissingNeverLooksSatisfied(t *testing.T) {
	verdicts := []Verdict{{Verifier: "config", Evidence: EvidenceMissing, Security: SecuritySatisfied}}
	level, security, _, _ := MergeVerdicts(verdicts)
	if level != EvidenceMissing || security != SecurityUnknown {
		t.Fatalf("a satisfied verdict with no evidence became %s/%s", level, security)
	}
}

func TestMergeVerdictsReportsConstrained(t *testing.T) {
	verdicts := []Verdict{{Verifier: "approval", Evidence: EvidenceMissing, Security: SecurityConstrained}}
	level, security, explain, _ := MergeVerdicts(verdicts)
	if level != EvidenceMissing || security != SecurityConstrained {
		t.Fatalf("axes = %s/%s, want missing/constrained", level, security)
	}
	if len(explain) == 0 {
		t.Fatal("constrained state must be explained")
	}
}

func TestEnforceIntegrityDowngradesUnverifiableVerified(t *testing.T) {
	bundle := evidence.NewBundle("demo")
	item := evidence.NewItem(evidence.KindHTTPExchange, "vendor:report", evidence.OutcomeNoViolation, "reported clean")
	item.Payload = &evidence.Payload{Text: "status=200"}
	if err := item.Seal(""); err != nil {
		t.Fatal(err)
	}
	if _, err := bundle.Add(item); err != nil {
		t.Fatal(err)
	}
	index := Index(bundle)
	verdict := Verdict{Verifier: "replay", Evidence: EvidenceVerified, Security: SecuritySatisfied, EvidenceIDs: []string{item.ID}}
	adjusted, changed := EnforceIntegrity(verdict, index)
	if !changed || adjusted.Evidence != EvidenceSupported {
		t.Fatalf("third-party capture stayed at %s", adjusted.Evidence)
	}
	if len(adjusted.Gaps) == 0 {
		t.Fatal("downgrade was not explained")
	}
}

func TestLocalIntactVerifiedSurvivesEnforcement(t *testing.T) {
	bundle := evidence.NewBundle("demo")
	item := evidence.NewItem(evidence.KindHTTPExchange, "collector:replay", evidence.OutcomeNoViolation, "replayed")
	item.Lineage.Trust = evidence.TrustLocal
	item.Payload = &evidence.Payload{Text: "status=403"}
	if err := item.Seal(""); err != nil {
		t.Fatal(err)
	}
	if _, err := bundle.Add(item); err != nil {
		t.Fatal(err)
	}
	index := Index(bundle)
	verdict := Verdict{Verifier: "replay", Evidence: EvidenceVerified, Security: SecuritySatisfied, EvidenceIDs: []string{item.ID}}
	if _, changed := EnforceIntegrity(verdict, index); changed {
		t.Fatal("locally replayed evidence was downgraded")
	}
}
