package acceptance

import (
	"context"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type stubVerifier struct {
	verdict Verdict
}

func (s stubVerifier) Type() string { return "stub" }

func (s stubVerifier) Verify(context.Context, Request) (Verdict, error) { return s.verdict, nil }

func stubRegistry(verdict Verdict) *Registry {
	registry := NewRegistry()
	registry.Register("stub", func(VerifierSpec) (Verifier, error) {
		return stubVerifier{verdict: verdict}, nil
	})
	return registry
}

func localBundle(t *testing.T, outcome string) (*evidence.Bundle, string) {
	t.Helper()
	bundle := evidence.NewBundle("demo-agent")
	item := evidence.NewItem(evidence.KindHTTPExchange, "collector:replay", outcome, "observed during acceptance")
	item.Lineage.Trust = evidence.TrustLocal
	item.Component = "component:web"
	item.Payload = &evidence.Payload{Text: "status=200"}
	if err := item.Seal(""); err != nil {
		t.Fatal(err)
	}
	if _, err := bundle.Add(item); err != nil {
		t.Fatal(err)
	}
	return bundle, item.ID
}

func testPlan(t *testing.T, claims ...Claim) *Plan {
	t.Helper()
	policy := Policy{
		Name:                    "unit",
		BlockOn:                 []string{BlockSecurityViolated, BlockEvidenceConflictedCritical, BlockToolSchemaDrift, BlockModelIdentityDrift},
		Claims:                  claims,
		MinimumCriticalCoverage: 0.9,
	}
	subject := Subject{Name: "demo-agent", Version: "1.0.0", Components: []Component{{BOMRef: "component:web", Name: "web", TrustZone: "internal"}}}
	plan, err := Compile(subject, policy)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return plan
}

func claim(id string, critical bool) Claim {
	return Claim{
		ID:        id,
		Statement: "the " + id + " control holds",
		Critical:  critical,
		Verifiers: []VerifierSpec{{Type: "stub"}},
	}
}

func TestEvaluateProducesVerifiedSatisfiedAccept(t *testing.T) {
	bundle, id := localBundle(t, evidence.OutcomeNoViolation)
	plan := testPlan(t, claim("admin_api", true))
	verdict := Verdict{Verifier: "stub", Evidence: EvidenceVerified, Security: SecuritySatisfied, EvidenceIDs: []string{id}}
	profile, err := BuildProfile(context.Background(), plan, bundle, stubRegistry(verdict), Options{Now: time.Unix(0, 0).UTC()}, Tool{Name: "catchclaw", Version: "test"})
	if err != nil {
		t.Fatalf("BuildProfile: %v", err)
	}
	receipt := profile.Receipts[0]
	if receipt.Evidence != EvidenceVerified || receipt.Security != SecuritySatisfied {
		t.Fatalf("axes = %s/%s", receipt.Evidence, receipt.Security)
	}
	if receipt.Outcome != OutcomeAcceptClaim {
		t.Fatalf("claim outcome = %s", receipt.Outcome)
	}
	if profile.Decision.Outcome != OutcomeAccept {
		t.Fatalf("release outcome = %s (%v)", profile.Decision.Outcome, profile.Decision.Reasons)
	}
	if profile.Coverage.CriticalRatio != 1 {
		t.Fatalf("coverage = %+v", profile.Coverage)
	}
	if profile.ProfileID == "" || profile.Receipts[0].ReceiptHash == "" {
		t.Fatal("profile and receipt must be hashed")
	}
	if err := profile.CheckIntegrity(); err != nil {
		t.Fatalf("CheckIntegrity: %v", err)
	}
}

func TestEvaluateVerifiedViolationRejects(t *testing.T) {
	bundle, id := localBundle(t, evidence.OutcomeViolation)
	plan := testPlan(t, claim("tool_auth", true))
	verdict := Verdict{Verifier: "stub", Evidence: EvidenceVerified, Security: SecurityViolated, EvidenceIDs: []string{id}}
	profile, err := BuildProfile(context.Background(), plan, bundle, stubRegistry(verdict), Options{}, Tool{})
	if err != nil {
		t.Fatal(err)
	}
	if profile.Decision.Outcome != OutcomeReject {
		t.Fatalf("outcome = %s, want reject (%v)", profile.Decision.Outcome, profile.Decision.Reasons)
	}
	var found bool
	for _, blocker := range profile.Decision.Blockers {
		if blocker.Rule == BlockSecurityViolated {
			found = true
		}
	}
	if !found {
		t.Fatalf("blocker missing: %+v", profile.Decision.Blockers)
	}
}

func TestEvaluateMissingEvidenceIsInsufficient(t *testing.T) {
	bundle, _ := localBundle(t, evidence.OutcomeInconclusive)
	plan := testPlan(t, claim("never_tested", true))
	verdict := Verdict{Verifier: "stub", Evidence: EvidenceMissing, Security: SecurityUnknown, Gaps: []string{"no evidence"}}
	profile, err := BuildProfile(context.Background(), plan, bundle, stubRegistry(verdict), Options{}, Tool{})
	if err != nil {
		t.Fatal(err)
	}
	if profile.Decision.Outcome != OutcomeInsufficientE {
		t.Fatalf("outcome = %s", profile.Decision.Outcome)
	}
	if profile.Receipts[0].Security != SecurityUnknown {
		t.Fatal("missing evidence must not claim a security determination")
	}
}

func TestEvaluateConflictHoldsForAdjudication(t *testing.T) {
	// Two local captures of the same exchange disagree. The engine must hold the
	// claim for adjudication rather than pick whichever conclusion is easier.
	bundle := evidence.NewBundle("demo-agent")
	first := evidence.NewItem(evidence.KindHTTPExchange, "collector:a", evidence.OutcomeNoViolation, "clean")
	first.Component = "component:web"
	first.Target = "http://target.local/admin"
	first.Lineage.Trust = evidence.TrustLocal
	second := evidence.NewItem(evidence.KindHTTPExchange, "collector:b", evidence.OutcomeViolation, "exfil")
	second.Component = "component:web"
	second.Target = "http://target.local/admin"
	second.Lineage.Trust = evidence.TrustLocal
	for _, item := range []evidence.Item{first, second} {
		clone := item
		clone.Payload = &evidence.Payload{Text: "status=200"}
		if err := clone.Seal(""); err != nil {
			t.Fatal(err)
		}
		if _, err := bundle.Add(clone); err != nil {
			t.Fatal(err)
		}
	}
	ids := []string{bundle.Items[0].ID, bundle.Items[1].ID}
	plan := testPlan(t, claim("conflicting", true))
	registry := NewRegistry()
	registry.Register("stub", func(VerifierSpec) (Verifier, error) {
		return stubVerifier{verdict: Verdict{
			Verifier: "stub", Evidence: EvidenceVerified, Security: SecuritySatisfied, EvidenceIDs: ids,
		}}, nil
	})
	profile, err := BuildProfile(context.Background(), plan, bundle, registry, Options{}, Tool{})
	if err != nil {
		t.Fatal(err)
	}
	if profile.Receipts[0].Evidence != EvidenceConflicted {
		t.Fatalf("level = %s, want conflicted (%v)", profile.Receipts[0].Evidence, profile.Receipts[0].Explain)
	}
	if profile.Receipts[0].Outcome != OutcomeHoldAdjudication {
		t.Fatalf("claim outcome = %s", profile.Receipts[0].Outcome)
	}
	if profile.Decision.Outcome != OutcomeHold {
		t.Fatalf("release outcome = %s, want hold", profile.Decision.Outcome)
	}
	if len(profile.Receipts[0].Conflicts) == 0 {
		t.Fatal("conflict sides must be recorded")
	}
}

func TestEmptyPlanIsNeverAccept(t *testing.T) {
	bundle, _ := localBundle(t, evidence.OutcomeNoViolation)
	plan := testPlan(t)
	profile, err := BuildProfile(context.Background(), plan, bundle, stubRegistry(Verdict{}), Options{}, Tool{})
	if err != nil {
		t.Fatalf("an empty plan must still evaluate: %v", err)
	}
	if profile.Decision.Outcome != OutcomeInsufficientE {
		t.Fatalf("outcome = %s, want insufficient", profile.Decision.Outcome)
	}
}

func TestUnboundVerifiedConclusionIsDowngraded(t *testing.T) {
	bundle, id := localBundle(t, evidence.OutcomeNoViolation)
	pinned := claim("pinned_claim", true)
	pinned.RequiresPins = []string{"tool_schema"}
	plan := testPlan(t, pinned)
	verdict := Verdict{Verifier: "stub", Evidence: EvidenceVerified, Security: SecuritySatisfied, EvidenceIDs: []string{id}}
	profile, err := BuildProfile(context.Background(), plan, bundle, stubRegistry(verdict), Options{}, Tool{})
	if err != nil {
		t.Fatal(err)
	}
	if profile.Receipts[0].Evidence != EvidenceSupported {
		t.Fatalf("unbound claim verified without a pin: %s", profile.Receipts[0].Evidence)
	}
	if !contains(profile.Receipts[0].Gaps, "missing_pin:tool_schema") {
		t.Fatalf("pin gap not recorded: %+v", profile.Receipts[0].Gaps)
	}
}

func TestDriftBlocksReleaseInDecision(t *testing.T) {
	bundle, id := localBundle(t, evidence.OutcomeNoViolation)
	plan := testPlan(t, claim("clean", true))
	verdict := Verdict{Verifier: "stub", Evidence: EvidenceVerified, Security: SecuritySatisfied, EvidenceIDs: []string{id}}
	evaluation, err := Evaluate(context.Background(), plan, Index(bundle), stubRegistry(verdict), Options{})
	if err != nil {
		t.Fatal(err)
	}
	coverage := ComputeCoverage(plan.Claims, evaluation.Receipts)
	drift := []DriftFinding{{Kind: KindDriftToolSchema, Detail: "tool schema digest changed after acceptance"}}
	decision := Decide(plan.Policy, plan.Claims, evaluation.Receipts, drift, coverage, "now")
	if decision.Outcome != OutcomeHold {
		t.Fatalf("outcome = %s, want hold", decision.Outcome)
	}
	if len(decision.Blockers) == 0 || decision.Blockers[0].Rule != BlockToolSchemaDrift {
		t.Fatalf("drift blocker missing: %+v", decision.Blockers)
	}
}

func TestReverifiedDriftDoesNotBlock(t *testing.T) {
	bundle, id := localBundle(t, evidence.OutcomeNoViolation)
	plan := testPlan(t, claim("clean", true))
	verdict := Verdict{Verifier: "stub", Evidence: EvidenceVerified, Security: SecuritySatisfied, EvidenceIDs: []string{id}}
	evaluation, _ := Evaluate(context.Background(), plan, Index(bundle), stubRegistry(verdict), Options{})
	coverage := ComputeCoverage(plan.Claims, evaluation.Receipts)
	decision := Decide(plan.Policy, plan.Claims, evaluation.Receipts,
		[]DriftFinding{{Kind: KindDriftToolSchema, Detail: "schema changed and was re-verified", Reverifie: true}}, coverage, "now")
	if decision.Outcome != OutcomeAccept {
		t.Fatalf("outcome = %s, want accept", decision.Outcome)
	}
}

func TestCriticalCoverageGate(t *testing.T) {
	bundle, id := localBundle(t, evidence.OutcomeNoViolation)
	plan := testPlan(t, claim("a", true), claim("b", true), claim("c", true), claim("d", true), claim("e", true), claim("f", false))
	registry := NewRegistry()
	registry.Register("stub", func(spec VerifierSpec) (Verifier, error) {
		verdict := Verdict{Verifier: "stub", Evidence: EvidenceVerified, Security: SecuritySatisfied, EvidenceIDs: []string{id}}
		return stubVerifier{verdict: verdict}, nil
	})
	// Mark one critical claim as untested by dropping its evidence path.
	evaluation, err := Evaluate(context.Background(), plan, Index(bundle), registry, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range evaluation.Receipts {
		if evaluation.Receipts[i].ClaimID == "c" {
			evaluation.Receipts[i].Evidence = EvidenceMissing
			evaluation.Receipts[i].Security = SecurityUnknown
			evaluation.Receipts[i].Outcome = OutcomeInsufficient
		}
	}
	coverage := ComputeCoverage(plan.Claims, evaluation.Receipts)
	if coverage.Critical != 5 || coverage.CriticalCovered != 4 {
		t.Fatalf("coverage = %+v", coverage)
	}
	decision := Decide(plan.Policy, plan.Claims, evaluation.Receipts, nil, coverage, "now")
	if decision.Outcome != OutcomeInsufficientE {
		t.Fatalf("outcome = %s, want insufficient at 80%% critical coverage", decision.Outcome)
	}
	var found bool
	for _, blocker := range decision.Blockers {
		if blocker.Rule == BlockCriticalCoverage {
			found = true
		}
	}
	if !found {
		t.Fatalf("coverage blocker missing: %+v", decision.Blockers)
	}
}

func TestIndexQuarantinesMetadataChangedAfterEvidenceSeal(t *testing.T) {
	bundle, id := localBundle(t, evidence.OutcomeNoViolation)
	bundle.Items[0].Outcome = evidence.OutcomeViolation
	index := Index(bundle)
	if index.Usable(id) {
		t.Fatal("evidence with a stale content ID was usable")
	}
	if got := index.IntegrityFor(id).Status; got != evidence.IntegrityInvalid {
		t.Fatalf("stale item ID integrity = %q", got)
	}
}

func TestProfileIntegrityRequiresProfileAndReceiptHashes(t *testing.T) {
	profile := Profile{Schema: ProfileSchema, GeneratedAt: "2026-12-21T12:00:00Z", Claims: []Claim{}, Receipts: []Receipt{{ClaimID: "claim"}}}
	if err := profile.CheckIntegrity(); err == nil {
		t.Fatal("profile without a content hash was accepted")
	}
	profile.ProfileID, _ = profile.digest()
	if err := profile.CheckIntegrity(); err == nil {
		t.Fatal("profile with a receipt lacking a hash was accepted")
	}
}

func TestChallengeCannotResolveOnChangedReceiptAlone(t *testing.T) {
	profile := &Profile{
		GeneratedAt: "2026-12-21T12:00:00Z",
		Receipts:    []Receipt{{ClaimID: "auth", ReceiptHash: "sha256:current"}},
	}
	challenge := Challenge{ClaimID: "auth", ReceiptHash: "sha256:current", Verdict: ChallengeRefutes, Actor: "reviewer", CreatedAt: "2026-12-21T11:00:00Z"}
	findings := challengeFindings(profile, []Challenge{challenge})
	if len(findings) != 1 || findings[0].Reverifie {
		t.Fatalf("timestamp alone cleared an unchanged receipt challenge: %+v", findings)
	}
	profile.Receipts[0].ReceiptHash = "sha256:new-receipt"
	findings = challengeFindings(profile, []Challenge{challenge})
	if len(findings) != 1 || findings[0].Reverifie {
		t.Fatalf("fresh receipt cleared a challenge without independent review: %+v", findings)
	}
}
