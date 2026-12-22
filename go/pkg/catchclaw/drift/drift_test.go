package drift

import (
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func driftProfile(version string, pins []acceptance.Pin, claims []acceptance.Claim, receipts []acceptance.Receipt) *acceptance.Profile {
	return &acceptance.Profile{
		ProfileID:   "sha256:" + version,
		GeneratedAt: "2026-01-01T00:00:00Z",
		Subject:     acceptance.Subject{Name: "agent", Version: version, Pins: pins},
		Claims:      claims,
		Receipts:    receipts,
		Coverage:    acceptance.Coverage{CriticalRatio: 1},
	}
}

func TestCompareRequiresCandidateAndReportsInitialBaseline(t *testing.T) {
	if _, err := Compare(nil, nil, nil); err == nil {
		t.Fatal("nil candidate must be rejected")
	}
	report, err := Compare(nil, driftProfile("1", nil, nil, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.BaselineID != "" || len(report.Findings) != 0 || len(report.Explain) == 0 {
		t.Fatalf("initial baseline report = %+v", report)
	}
}

func TestChangedToolSchemaBlocksUntilFreshCapture(t *testing.T) {
	oldDigest := "sha256:" + repeat("a", 64)
	newDigest := "sha256:" + repeat("b", 64)
	baseline := driftProfile("1.0", []acceptance.Pin{{Kind: "tool_schema", Ref: "lookup", Digest: oldDigest}}, nil, nil)
	candidate := driftProfile("1.0", []acceptance.Pin{{Kind: "tool_schema", Ref: "lookup", Digest: newDigest}}, nil, nil)

	withoutCapture, err := Compare(baseline, candidate, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(withoutCapture.Findings) != 1 || withoutCapture.Findings[0].Reverifie {
		t.Fatalf("changed schema should remain unresolved: %+v", withoutCapture.Findings)
	}
	if blocked := Blocking(withoutCapture.Findings); len(blocked) != 1 {
		t.Fatalf("Blocking returned %d findings, want one", len(blocked))
	}

	bundle := evidence.NewBundle("agent")
	capture := evidence.NewItem(evidence.KindSchemaCapture, "local-recheck", evidence.OutcomeNoViolation, "schema recaptured")
	capture.Component = "lookup"
	capture.CapturedAt = "2026-01-02T00:00:00Z"
	capture.Attributes = map[string]string{"digest": newDigest}
	if err := capture.Seal(""); err != nil {
		t.Fatal(err)
	}
	if _, err := bundle.Add(capture); err != nil {
		t.Fatal(err)
	}
	withCapture, err := Compare(baseline, candidate, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if len(withCapture.Findings) != 1 || !withCapture.Findings[0].Reverifie {
		t.Fatalf("fresh matching capture should resolve schema drift: %+v", withCapture.Findings)
	}
	if blocked := Blocking(withCapture.Findings); len(blocked) != 0 {
		t.Fatalf("reverified drift still blocks: %+v", blocked)
	}
}

func TestCompareFlagsDroppedCriticalClaimAndWeakerReceipt(t *testing.T) {
	baseline := driftProfile("1.0", nil, []acceptance.Claim{
		{ID: "auth", Statement: "tool calls require auth", Critical: true},
		{ID: "egress", Statement: "egress is bounded"},
	}, []acceptance.Receipt{{ClaimID: "auth", Evidence: acceptance.EvidenceVerified, Security: acceptance.SecuritySatisfied}})
	candidate := driftProfile("1.0", nil, nil, []acceptance.Receipt{{ClaimID: "auth", Evidence: acceptance.EvidenceSupported, Security: acceptance.SecurityUnknown}})
	report, err := Compare(baseline, candidate, nil)
	if err != nil {
		t.Fatal(err)
	}
	wanted := map[string]bool{
		acceptance.KindDriftClaimRemoved:   false,
		acceptance.KindDriftEvidenceWeaken: false,
		acceptance.KindDriftSecurityWorse:  false,
	}
	for _, finding := range report.Findings {
		if _, ok := wanted[finding.Kind]; ok {
			wanted[finding.Kind] = true
		}
	}
	for kind, found := range wanted {
		if !found {
			t.Errorf("missing drift kind %s in %+v", kind, report.Findings)
		}
	}
}

func repeat(value string, count int) string {
	result := ""
	for range count {
		result += value
	}
	return result
}
