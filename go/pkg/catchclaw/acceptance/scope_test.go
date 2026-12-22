package acceptance_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/drift"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

func TestClaimEvidenceScopeMatrix(t *testing.T) {
	const component = "component:billing"
	claim := acceptance.Claim{ID: "invoice", Components: []string{component}, Control: "read", Controls: []string{"archive"}}
	tests := []struct {
		name     string
		ref      string
		controls []string
		hints    []string
		want     bool
	}{
		{name: "same component and primary control", ref: component, controls: []string{"read"}, want: true},
		{name: "same component and alternate control", ref: component, controls: []string{"archive"}, want: true},
		{name: "same component other control", ref: component, controls: []string{"write"}},
		{name: "other component", ref: "component:orders", controls: []string{"read"}, hints: []string{"invoice"}},
		{name: "other claim with same control", ref: component, controls: []string{"read"}, hints: []string{"refund", "settle"}},
		{name: "multiple hints include claim", ref: " COMPONENT:BILLING ", controls: []string{" READ "}, hints: []string{"refund", " INVOICE "}, want: true},
		{name: "hint cannot replace control", ref: component, hints: []string{"invoice"}},
		{name: "no scope metadata"},
		{name: "subject-wide report with control", controls: []string{"read"}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item := evidence.NewItem(evidence.KindText, "test:collector", evidence.OutcomeNoViolation, "observation")
			item.Component, item.Controls, item.Claims = tt.ref, tt.controls, tt.hints
			bundle := evidence.NewBundle("billing")
			if _, err := bundle.Add(item); err != nil {
				t.Fatal(err)
			}
			// A duplicate crossing the in-memory SDK boundary adds no observation.
			bundle.Items = append(bundle.Items, bundle.Items[0])
			indexed, quarantined := acceptance.Index(bundle).ForClaim(claim)
			items := (acceptance.Request{Claim: claim, Bundle: bundle}).Items()
			count := 0
			if tt.want {
				count = 1
			}
			if actual := acceptance.Relevant(claim, item); actual != tt.want || len(indexed) != count || len(items) != count || len(quarantined) != 0 {
				t.Fatalf("relevance=%t index=%d request=%d quarantined=%d want relevance=%t count=%d", actual, len(indexed), len(items), len(quarantined), tt.want, count)
			}
		})
	}
}

func TestClaimEvidenceDoesNotShareMutableState(t *testing.T) {
	item := evidence.NewItem(evidence.KindConfigSnapshot, "test:collector", evidence.OutcomeNoViolation, "configuration")
	item.Controls = []string{"read"}
	item.Claims = []string{"invoice"}
	item.Attributes = map[string]string{"region": "local"}
	item.WithPayload([]byte("{\"approved\":true}")).WithTrust(evidence.TrustLocal, "test")
	bundle := evidence.NewBundle("billing")
	if _, err := bundle.Add(item); err != nil {
		t.Fatal(err)
	}
	index := acceptance.Index(bundle)
	claim := acceptance.Claim{ID: "invoice", Control: "read"}
	original := bundle.Items[0].ID
	if index.Usable("unknown") {
		t.Fatal("unknown evidence ID is usable")
	}

	change := func(item *evidence.Item) {
		item.Attributes["region"] = "edited"
		item.Payload.Inline[0] = 'X'
		item.Controls[0] = "unrelated"
		item.Claims[0] = "different"
	}
	change(&bundle.Items[0])
	change(&index.Bundle().Items[0])
	scoped, _ := index.ForClaim(claim)
	change(&scoped[0])
	returned, ok := index.Item(original)
	if !ok {
		t.Fatal("ID disappeared from index")
	}
	change(&returned)
	scoped, _ = index.ForClaim(claim)
	if len(scoped) != 1 || scoped[0].Attributes["region"] != "local" ||
		string(scoped[0].Payload.Inline) != "{\"approved\":true}" ||
		!index.IntegrityFor(original).Verified() {
		t.Fatalf("indexed observation changed: %+v", scoped)
	}
}

func TestEvidenceIdentifierReuseQuarantinesBothInputOrders(t *testing.T) {
	bundle := scopedConfigBundle(t, true)
	original := bundle.Items[0]
	changed := original
	changed.Claims = []string{"unrelated"}
	for _, items := range [][]evidence.Item{{original, changed}, {changed, original}} {
		bundle.Items = items
		index := acceptance.Index(bundle)
		usable, quarantined := index.ForClaim(acceptance.Claim{ID: "invoice", Control: "read"})
		if len(usable) != 0 || len(quarantined) != 1 || index.Usable(original.ID) {
			t.Fatalf("ambiguous ID usable=%+v quarantine=%+v", usable, quarantined)
		}
	}
}

func TestScopedReceiptsKeepRegressionsVisibleAtFullCoverage(t *testing.T) {
	policy := acceptance.Policy{Name: "billing", Claims: []acceptance.Claim{
		scopedConfigClaim("invoice", "read"),
		scopedConfigClaim("refund", "write"),
	}}
	subject := acceptance.Subject{Name: "billing", Version: "1"}
	plan, err := acceptance.Compile(subject, policy)
	if err != nil {
		t.Fatal(err)
	}
	makeProfile := func(scope *evidence.Bundle, at time.Time) *acceptance.Profile {
		t.Helper()
		profile, err := acceptance.BuildProfile(t.Context(), plan, scope, verifier.NewRegistry(), acceptance.Options{Now: at}, acceptance.Tool{})
		if err != nil {
			t.Fatal(err)
		}
		digest, err := scope.Digest()
		if err != nil {
			t.Fatal(err)
		}
		if profile.BundleDigest != digest {
			t.Fatal("profile bundle digest diverges from its complete input")
		}
		for _, receipt := range profile.Receipts {
			if receipt.BundleDigest != digest {
				t.Fatalf("claim %s is bound to a different input", receipt.ClaimID)
			}
		}
		return profile
	}
	at := time.Date(2026, 12, 22, 1, 0, 0, 0, time.UTC)
	baseline := makeProfile(scopedConfigBundle(t, true), at)
	afterBundle := scopedConfigBundle(t, false)
	candidate := makeProfile(afterBundle, at.Add(time.Hour))
	invoice, ok := candidate.Receipt("invoice")
	if !ok || invoice.Evidence != acceptance.EvidenceVerified || invoice.Security != acceptance.SecuritySatisfied || len(invoice.Conflicts) != 0 || !slices.Equal(invoice.EvidenceIDs, []string{afterBundle.Items[0].ID}) {
		t.Fatalf("invoice control leaked across same-component controls: %+v", invoice)
	}
	refund, ok := candidate.Receipt("refund")
	if !ok || refund.Evidence != acceptance.EvidenceVerified || refund.Security != acceptance.SecurityViolated || !slices.Equal(refund.EvidenceIDs, []string{afterBundle.Items[1].ID}) {
		t.Fatalf("adverse refund control was not retained: %+v", refund)
	}
	if baseline.Decision.Outcome != acceptance.OutcomeAccept || candidate.Decision.Outcome != acceptance.OutcomeReject ||
		baseline.Coverage.CriticalRatio != 1 || candidate.Coverage.CriticalRatio != 1 {
		t.Fatalf("baseline=%s candidate=%s critical coverage=%.2f/%.2f", baseline.Decision.Outcome, candidate.Decision.Outcome, baseline.Coverage.CriticalRatio, candidate.Coverage.CriticalRatio)
	}
	report, err := drift.Compare(baseline, candidate, afterBundle)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(report.Findings, func(f acceptance.DriftFinding) bool {
		return f.Kind == acceptance.KindDriftSecurityWorse && f.ClaimID == "refund"
	}) {
		t.Fatalf("no per-claim regression reported at unchanged coverage: %+v", report.Findings)
	}
}

func TestContradictionRequiresSharedControlInClaimScope(t *testing.T) {
	claim := scopedConfigClaim("billing", "read")
	claim.Controls = []string{"write"}
	plan, err := acceptance.Compile(acceptance.Subject{Name: "billing", Version: "1"}, acceptance.Policy{
		Name: "billing", Claims: []acceptance.Claim{claim},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sameControl := range []bool{false, true} {
		original := scopedConfigBundle(t, false)
		bundle := evidence.NewBundle(original.Subject)
		for i, item := range original.Items {
			// Sharing only an unrelated control must not create a conflict.
			item.Controls = append(item.Controls, "other")
			if i == 1 && sameControl {
				item.Controls = append(item.Controls, "read")
			}
			if _, err := bundle.Add(item); err != nil {
				t.Fatal(err)
			}
		}
		profile, err := acceptance.BuildProfile(t.Context(), plan, bundle, verifier.NewRegistry(), acceptance.Options{}, acceptance.Tool{})
		if err != nil {
			t.Fatal(err)
		}
		receipt, _ := profile.Receipt("billing")
		if sameControl {
			if len(receipt.Conflicts) != 1 || receipt.Evidence != acceptance.EvidenceConflicted ||
				!strings.HasSuffix(receipt.Conflicts[0].Detail, " / read reports both a violation and no violation") {
				t.Fatalf("shared control disagreement was not isolated: %+v", receipt)
			}
		} else if len(receipt.Conflicts) != 0 || receipt.Security != acceptance.SecurityViolated {
			t.Fatalf("unrelated controls produced a conflict or hid a violation: %+v", receipt)
		}
	}
}

func scopedConfigClaim(id, control string) acceptance.Claim {
	return acceptance.Claim{
		ID: id, Statement: "approval configuration matches policy", Control: control, Critical: true,
		Components: []string{"component:billing"},
		Verifiers: []acceptance.VerifierSpec{{Type: verifier.TypeConfig, Params: map[string]string{
			"path": "approval_required", "equals": "true",
		}}},
	}
}

func scopedConfigBundle(t *testing.T, approvalOK bool) *evidence.Bundle {
	t.Helper()
	bundle := evidence.NewBundle("billing")
	for i, control := range []string{"read", "write"} {
		raw, outcome := "{\"approval_required\":true}", evidence.OutcomeNoViolation
		if i == 1 && !approvalOK {
			raw, outcome = "{\"approval_required\":false}", evidence.OutcomeViolation
		}
		item := evidence.NewItem(evidence.KindConfigSnapshot, "test:collector", outcome, "configuration")
		item.Component = "component:billing"
		item.Controls = []string{control}
		item.WithPayload([]byte(raw)).WithTrust(evidence.TrustLocal, "test")
		if _, err := bundle.Add(item); err != nil {
			t.Fatal(err)
		}
	}
	return bundle
}

type mismatchedCitation struct {
	id string
}

func (m mismatchedCitation) Type() string { return "test-scope" }

func (m mismatchedCitation) Verify(_ context.Context, req acceptance.Request) (acceptance.Verdict, error) {
	// Check both the supported accessor and the legacy field a custom verifier may read.
	if len(req.Items()) != 1 || len(req.Bundle.Items) != 1 {
		return acceptance.Verdict{}, fmt.Errorf("request exposed unrelated evidence")
	}
	return acceptance.Verdict{
		Evidence: acceptance.EvidenceSupported, Security: acceptance.SecuritySatisfied,
		EvidenceIDs: []string{m.id},
	}, nil
}

func TestCitationsOutsideClaimCannotProduceCoverage(t *testing.T) {
	bundle := scopedConfigBundle(t, false)
	claim := scopedConfigClaim("invoice", "read")
	claim.Verifiers = []acceptance.VerifierSpec{{Type: "test-scope"}}
	policy := acceptance.Policy{Name: "billing", Claims: []acceptance.Claim{claim}}
	plan, err := acceptance.Compile(acceptance.Subject{Name: "billing", Version: "1"}, policy)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ id, reason string }{
		{bundle.Items[1].ID, "controls do not overlap"},
		{"ev_unknown", "evidence ID is not in the bundle"},
	} {
		t.Run(tt.reason, func(t *testing.T) {
			registry := acceptance.NewRegistry()
			registry.RegisterVerifier(mismatchedCitation{id: tt.id})
			profile, err := acceptance.BuildProfile(t.Context(), plan, bundle, registry, acceptance.Options{}, acceptance.Tool{})
			if err != nil {
				t.Fatal(err)
			}
			receipt, ok := profile.Receipt("invoice")
			if !ok || receipt.Evidence != acceptance.EvidenceMissing || receipt.Security != acceptance.SecurityUnknown ||
				len(receipt.EvidenceIDs) != 0 || !strings.Contains(strings.Join(receipt.Missing, " "), tt.reason) ||
				profile.Coverage.CriticalCovered != 0 || profile.Decision.Outcome != acceptance.OutcomeInsufficientE {
				t.Fatalf("out-of-scope citation accepted: receipt=%+v coverage=%+v", receipt, profile.Coverage)
			}
		})
	}
}
