package challenge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
)

func TestJudgeDecisionTableAndFixtureExpectation(t *testing.T) {
	original := acceptance.Receipt{Evidence: acceptance.EvidenceVerified, Security: acceptance.SecuritySatisfied}
	tests := []struct {
		name        string
		hadOriginal bool
		original    acceptance.Receipt
		challenger  acceptance.Receipt
		expect      *Expectation
		want        string
	}{
		{name: "no published receipt", hadOriginal: false, original: original, challenger: original, want: acceptance.ChallengeInconclusive},
		{name: "same axes confirm", hadOriginal: true, original: original, challenger: original, want: acceptance.ChallengeConfirms},
		{name: "missing evidence inconclusive", hadOriginal: true, original: original, challenger: acceptance.Receipt{Evidence: acceptance.EvidenceMissing, Security: acceptance.SecurityUnknown}, want: acceptance.ChallengeInconclusive},
		{name: "definite security disagreement refutes", hadOriginal: true, original: original, challenger: acceptance.Receipt{Evidence: acceptance.EvidenceVerified, Security: acceptance.SecurityViolated}, want: acceptance.ChallengeRefutes},
		{name: "conflicted evidence refutes", hadOriginal: true, original: original, challenger: acceptance.Receipt{Evidence: acceptance.EvidenceConflicted, Security: acceptance.SecurityUnknown}, want: acceptance.ChallengeRefutes},
		{name: "fixture expectation mismatch", hadOriginal: true, original: original, challenger: acceptance.Receipt{Evidence: acceptance.EvidenceVerified, Security: acceptance.SecurityViolated}, expect: &Expectation{Security: string(acceptance.SecuritySatisfied)}, want: acceptance.ChallengeDisagrees},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			verdict, summary := judge(test.original, test.hadOriginal, test.challenger, test.expect)
			if verdict != test.want {
				t.Fatalf("judge verdict = %q, want %q; summary=%q", verdict, test.want, summary)
			}
			if strings.TrimSpace(summary) == "" {
				t.Fatal("judge should explain the result")
			}
		})
	}
}

func TestStalenessBindsChallengeToProfileAndReceipt(t *testing.T) {
	profile := &acceptance.Profile{
		ProfileID: "profile-current",
		Receipts:  []acceptance.Receipt{{ClaimID: "auth", ReceiptHash: "receipt-current"}},
	}
	if stale, _ := Staleness(profile, &acceptance.Challenge{ProfileID: "profile-current", ClaimID: "auth", ReceiptHash: "receipt-current"}); stale {
		t.Fatal("matching challenge should still apply")
	}
	if stale, reason := Staleness(profile, &acceptance.Challenge{ProfileID: "profile-old", ClaimID: "auth"}); !stale || !strings.Contains(reason, "targets profile") {
		t.Fatalf("wrong-profile challenge state = %v, %q", stale, reason)
	}
	if stale, reason := Staleness(profile, &acceptance.Challenge{ProfileID: "profile-current", ClaimID: "removed"}); !stale || !strings.Contains(reason, "no longer part") {
		t.Fatalf("removed-claim challenge state = %v, %q", stale, reason)
	}
	if stale, reason := Staleness(profile, &acceptance.Challenge{ProfileID: "profile-current", ClaimID: "auth", ReceiptHash: "receipt-old"}); stale || !strings.Contains(reason, "re-evaluated") {
		t.Fatalf("updated-receipt challenge state = %v, %q", stale, reason)
	}
	if stale, _ := Staleness(nil, &acceptance.Challenge{}); !stale {
		t.Fatal("missing profile should be stale")
	}
}

func TestLoadFixtureValidatesSchemaAndResolvesEvidence(t *testing.T) {
	dir := t.TempDir()
	fixturePath := filepath.Join(dir, "fixture.yaml")
	if err := os.WriteFile(fixturePath, []byte("claim_id: auth\nevidence: cases/bundle.json\nactor: reviewer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture, err := LoadFixture(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	if fixture.Schema != acceptance.FixtureSchema || fixture.ClaimID != "auth" {
		t.Fatalf("loaded fixture = %+v", fixture)
	}
	if want := filepath.Join(dir, "cases", "bundle.json"); fixture.EvidencePath() != want {
		t.Fatalf("EvidencePath = %q, want %q", fixture.EvidencePath(), want)
	}

	if err := os.WriteFile(fixturePath, []byte("schema: unsupported/v9\nclaim_id: auth\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFixture(fixturePath); err == nil {
		t.Fatal("unsupported schema unexpectedly loaded")
	}
	if err := os.WriteFile(fixturePath, []byte("schema: catchclaw.acceptance-fixture/v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFixture(fixturePath); err == nil {
		t.Fatal("fixture without claim id unexpectedly loaded")
	}
}
