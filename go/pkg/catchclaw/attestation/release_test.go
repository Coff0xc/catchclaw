package attestation

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

func TestStrictReleaseBindsAuthorizationAndArtifacts(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	baselineKey := releaseKey(t, "baseline")
	candidateKey := releaseKey(t, "publisher")
	reviewerKey := releaseKey(t, "reviewer")
	overlay := &acceptance.Overlay{
		Subject: acceptance.OverlaySubject{
			Name: "Synthetic Agent", ProductID: "synthetic", Version: "2",
		},
	}
	plan := releasePlan(t, overlay)
	candidate, bundle := releaseProfile(t, plan, candidateKey, now.Add(-time.Hour))
	baselineOverlay := *overlay
	baselineOverlay.Subject.Version = "1"
	baseline, _ := releaseProfile(t, releasePlan(t, &baselineOverlay), baselineKey, now.Add(-2*time.Hour))
	authorization := ReleaseAuthorization{
		Schema: releaseAuthorizationSchema, ProductID: plan.Subject.ProductID, SubjectName: plan.Subject.Name,
		PlanID: plan.PlanID, PolicyDigest: baseline.PolicyDigest, BaselineProfileID: baseline.ProfileID,
		Grants: []ReleaseGrant{
			{candidateKey.KeyID, "publisher", RoleCandidatePublisher, now.Add(-time.Hour), now.Add(time.Hour)},
			{baselineKey.KeyID, "baseline", RoleBaselinePublisher, now.Add(-3 * time.Hour), now.Add(time.Hour)},
			{reviewerKey.KeyID, "reviewer", RoleChallengeReviewer, now.Add(-time.Hour), now.Add(time.Hour)},
		},
	}
	serialized, err := json.Marshal(authorization)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "authorization.json")
	if err := os.WriteFile(path, serialized, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadReleaseAuthorization(path)
	if err != nil {
		t.Fatal(err)
	}
	candidateReceipt := candidate.Receipts[0]
	challenge := acceptance.Challenge{
		Schema: acceptance.ChallengeSchema, ProfileID: candidate.ProfileID, ClaimID: candidateReceipt.ClaimID,
		ReceiptHash: candidateReceipt.ReceiptHash, Verdict: acceptance.ChallengeConfirms, Actor: "reviewer",
		CreatedAt: now.Format(time.RFC3339),
	}
	if err := Sign(&challenge, reviewerKey); err != nil {
		t.Fatal(err)
	}
	inputs := ReleaseInputs{
		Plan: plan, Overlay: overlay, Candidate: candidate, Baseline: baseline, Bundle: bundle,
		Trusted:    []Trust{baselineKey.AsTrust(), candidateKey.AsTrust(), reviewerKey.AsTrust()},
		Challenges: []acceptance.Challenge{challenge}, At: now,
	}
	archiveBefore, err := json.Marshal(baseline)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.CheckReleaseInputs(inputs); err != nil {
		t.Fatalf("authorized release inputs rejected: %v", err)
	}
	archiveAfter, err := json.Marshal(baseline)
	if err != nil {
		t.Fatal(err)
	}
	if string(archiveBefore) != string(archiveAfter) {
		t.Fatal("strict checks altered the signed archive")
	}
	if err := acceptance.VerifyEmbeddedSignature(baseline); err != nil {
		t.Fatalf("existing archive signature no longer verifies: %v", err)
	}

	for _, tc := range []struct {
		name string
		set  func(*ReleaseAuthorization, *ReleaseInputs)
		want string
	}{
		{"other subject", func(a *ReleaseAuthorization, _ *ReleaseInputs) { a.ProductID = "other" }, "subject"},
		{"different plan", func(_ *ReleaseAuthorization, i *ReleaseInputs) {
			i.Plan = releasePlan(t, &baselineOverlay)
		}, "pinned plan"},
		{"different overlay", func(_ *ReleaseAuthorization, i *ReleaseInputs) { i.Overlay = &baselineOverlay }, "overlay digest"},
		{"expired grant", func(a *ReleaseAuthorization, _ *ReleaseInputs) { a.Grants[0].ExpiresAt = now }, "no active candidate_publisher"},
		{"wrong role", func(a *ReleaseAuthorization, _ *ReleaseInputs) { a.Grants[0].KeyID = reviewerKey.KeyID }, "no active candidate_publisher"},
		{"wrong reviewer", func(a *ReleaseAuthorization, _ *ReleaseInputs) { a.Grants[2].Principal = "different" }, "challenge actor"},
		{"different baseline", func(a *ReleaseAuthorization, _ *ReleaseInputs) { a.BaselineProfileID = candidate.ProfileID }, "pinned accepted profile"},
		{"different policy", func(a *ReleaseAuthorization, _ *ReleaseInputs) {
			a.PolicyDigest = evidence.HashBytes([]byte("other policy"))
		}, "policy digest"},
		{"different bundle", func(_ *ReleaseAuthorization, i *ReleaseInputs) {
			other := *i.Bundle
			other.Notes = "a separately collected snapshot"
			i.Bundle = &other
		}, "evidence digest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := *loaded
			policy.Grants = append([]ReleaseGrant(nil), loaded.Grants...)
			configured := inputs
			tc.set(&policy, &configured)
			err := policy.CheckReleaseInputs(configured)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("strict check error = %v, want %q", err, tc.want)
			}
		})
	}
	signer, err := loaded.VerifyReleaseSigner(candidate, inputs.Trusted, RoleBaselinePublisher, now)
	if err != nil || !signer.Verification.Valid || !signer.Verification.Trusted || signer.Authorized {
		t.Fatalf("signature and role checks were conflated: %+v, %v", signer, err)
	}
	unknown, err := loaded.VerifyReleaseSigner(candidate, []Trust{baselineKey.AsTrust()}, RoleCandidatePublisher, now)
	if err != nil || !unknown.Verification.Valid || unknown.Verification.Trusted || unknown.Authorized {
		t.Fatalf("signature and trust checks were conflated: %+v, %v", unknown, err)
	}
}

func releaseKey(t *testing.T, principal string) *Key {
	t.Helper()
	key, err := Generate(principal)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func releasePlan(t *testing.T, overlay *acceptance.Overlay) *acceptance.Plan {
	t.Helper()
	subject, err := overlay.Apply(nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := acceptance.Compile(*subject, acceptance.Policy{
		Name:            "example",
		RequireEvidence: acceptance.RequireVerifiedOnly,
		Claims: []acceptance.Claim{{
			ID: "approval-enabled", Control: "approval", Statement: "Approval is enabled in the captured configuration.",
			Verifiers: []acceptance.VerifierSpec{{Type: "config", Params: map[string]string{"path": "approval_required", "equals": "true"}}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func releaseProfile(t *testing.T, plan *acceptance.Plan, key *Key, at time.Time) (*acceptance.Profile, *evidence.Bundle) {
	t.Helper()
	bundle := evidence.NewBundle(plan.Subject.Name + " " + plan.Subject.Version)
	item := evidence.NewItem(evidence.KindConfigSnapshot, "synthetic", evidence.OutcomeInconclusive, "captured approval configuration")
	item.Lineage.Trust = evidence.TrustLocal
	item.Controls = []string{"approval"}
	item.WithPayload(json.RawMessage(`{"approval_required":true}`))
	if _, err := bundle.Add(item); err != nil {
		t.Fatal(err)
	}
	profile, err := acceptance.BuildProfile(context.Background(), plan, bundle, verifier.NewRegistry(), acceptance.Options{Now: at}, acceptance.Tool{Name: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if profile.Decision.Outcome != acceptance.OutcomeAccept {
		t.Fatalf("test profile must be accepted: %+v", profile.Decision)
	}
	if err := Sign(profile, key); err != nil {
		t.Fatal(err)
	}
	return profile, bundle
}
