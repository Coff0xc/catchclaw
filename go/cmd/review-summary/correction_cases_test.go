package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/reviewsummary"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/challenge"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

func reviewResult(t *testing.T, f *disputeFixture, reason string) correctionResult {
	t.Helper()
	got, err := reviewsummary.Evaluate(f.req)
	if err != nil || got.Accepted || bytes.Contains(got.Markdown, []byte(private)) || !bytes.Contains(got.Markdown, []byte(reason)) {
		t.Fatalf("review %s: %v", reason, err)
	}
	return correctionCheck(t, got.JSON, reason)
}

func TestChallengeReviewRelevantReplacementOnly(t *testing.T) {
	tests := []struct {
		name, payload, reason string
		edit                  func(f *disputeFixture)
	}{
		{"timestamp only", oldPayload, "no_relevant_change", func(f *disputeFixture) { f.req.Inputs.Bundle = f.req.BaselineBundle }},
		{"re-export", oldPayload, "no_relevant_change", func(f *disputeFixture) { f.req.Inputs.Bundle.Items[0].Observation = "fresh metadata" }},
		{"same object sibling", `{"access":{"mode":"token","other":"fixed"},"label":"changed"}`, "no_relevant_change", nil},
		{"unrelated evidence", oldPayload, "no_relevant_change", func(f *disputeFixture) {
			b := f.req.Inputs.Bundle
			extra := b.Items[0]
			extra.Controls = []string{"unrelated"}
			extra.WithPayload(json.RawMessage(fixedPayload))
			b.Items = append(b.Items, extra)
		}},
		{"old and new coexist", fixedPayload, "ambiguous_evidence", func(f *disputeFixture) {
			b := f.req.Inputs.Bundle
			b.Items = append(b.Items, f.req.BaselineBundle.Items[0])
		}},
		{"case ambiguity", `{"access":{"mode":"mutual_tls","Mode":"token"}}`, "unambiguous_scalar_required", nil},
		{"preexisting correction", fixedPayload, "observation_predates_challenge", func(f *disputeFixture) {
			f.req.Inputs.Bundle.Items[0].CapturedAt = f.req.Inputs.Challenges[0].CreatedAt
		}},
		{"new target", fixedPayload, "observation_scope_changed", func(f *disputeFixture) { f.req.Inputs.Bundle.Items[0].Target = "other" }},
		{"different source", fixedPayload, "observation_scope_changed", func(f *disputeFixture) { f.req.Inputs.Bundle.Items[0].Source = "other" }},
		{"different component scope", fixedPayload, "evidence_scope_mismatch", func(f *disputeFixture) { f.req.Inputs.Bundle.Items[0].Component = "API" }},
		{"observation after candidate", fixedPayload, "observation_time_invalid", func(f *disputeFixture) { f.req.Inputs.Bundle.Items[0].CapturedAt = now.Format(time.RFC3339) }},
		{"unsigned correction", fixedPayload, "signed_review_required", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := disputeSample(t, now)
			f.req.Inputs.Bundle = f.bundle(t, tt.payload, now.Add(-2*time.Hour))
			if tt.edit != nil {
				tt.edit(f)
			}
			f.rebuild(t)
			reviewResult(t, f, tt.reason)
			if tt.reason != "signed_review_required" {
				if _, err := reviewsummary.PrepareCorrection(f.req); err == nil || err.Error() != tt.reason {
					t.Fatalf("unexpected draft result: %v", err)
				}
			}
		})
	}
}

func TestChallengeReviewRejectsFalseAuthority(t *testing.T) {
	tests := []struct {
		name, reason string
		edit         func(f *disputeFixture, r *challenge.Review)
		reSign       bool
	}{
		{"unsigned", "unsigned_review", func(_ *disputeFixture, r *challenge.Review) { r.Signature = nil }, false},
		{"tampered", "invalid_review_signature", func(_ *disputeFixture, r *challenge.Review) { r.Correction.Corrected.ItemID = "not-replayed" }, false},
		{"wrong original", "reviewed_difference_mismatch", func(_ *disputeFixture, r *challenge.Review) {
			r.Correction.Original.ReceiptHash = r.Correction.Corrected.ReceiptHash
		}, true},
		{"wrong evidence", "reviewed_difference_mismatch", func(_ *disputeFixture, r *challenge.Review) {
			r.Correction.Corrected.ItemID = r.Correction.Original.ItemID
		}, true},
		{"wrong field", "reviewed_difference_mismatch", func(_ *disputeFixture, r *challenge.Review) {
			r.Correction.FieldDigest = evidence.HashBytes([]byte("other.field"))
		}, true},
		{"other objection", "review_challenge_mismatch", func(_ *disputeFixture, r *challenge.Review) { r.Correction.ChallengeDigest = r.Correction.ClaimDigest }, true},
		{"no recipient key", "review_key_not_pinned", func(f *disputeFixture, _ *challenge.Review) { f.req.CorrectionTrust = nil }, false},
		{"other key", "review_key_not_pinned", func(f *disputeFixture, _ *challenge.Review) {
			f.req.CorrectionTrust = []attestation.Trust{f.objector.AsTrust()}
		}, false},
		{"missing external grant", "reviewer_grant_invalid", func(f *disputeFixture, _ *challenge.Review) {
			f.req.Authorization.Grants = f.req.Authorization.Grants[:3]
		}, false},
		{"expired at verification", "reviewer_grant_invalid", func(f *disputeFixture, _ *challenge.Review) {
			f.req.Inputs.At = now.Add(time.Hour)
			f.req.Authorization.Grants[3].ExpiresAt = f.req.Inputs.At
		}, false},
		{"not yet granted at review", "reviewer_grant_invalid", func(f *disputeFixture, _ *challenge.Review) {
			f.req.Inputs.At = now.Add(time.Hour)
			f.req.Authorization.Grants[3].NotBefore = f.req.Inputs.At
		}, false},
		{"same objector principal", "reviewer_not_independent", func(f *disputeFixture, _ *challenge.Review) {
			f.req.Authorization.Grants[3].Principal = f.objector.Principal
		}, false},
		{"same publisher principal", "reviewer_not_independent", func(f *disputeFixture, _ *challenge.Review) {
			f.req.Authorization.Grants[3].Principal = f.baseline.Principal
		}, false},
		{"same publisher key", "reviewer_not_independent", func(f *disputeFixture, r *challenge.Review) {
			f.reviewer = f.publisher
			f.req.CorrectionTrust = []attestation.Trust{f.publisher.AsTrust()}
			r.ReviewerKeyID = f.publisher.KeyID
		}, true},
		{"self review", "reviewer_not_independent", func(f *disputeFixture, r *challenge.Review) {
			f.reviewer = f.objector
			f.req.CorrectionTrust = []attestation.Trust{f.objector.AsTrust()}
			r.ReviewerKeyID = f.objector.KeyID
		}, true},
		{"future", "review_time_invalid", func(_ *disputeFixture, r *challenge.Review) { r.ReviewedAt = now.Add(time.Minute).Format(time.RFC3339) }, true},
		{"before correction", "review_time_invalid", func(_ *disputeFixture, r *challenge.Review) {
			r.ReviewedAt = now.Add(-2 * time.Hour).Format(time.RFC3339)
		}, true},
		{"substituted bundle", "evidence_bundle_mismatch", func(f *disputeFixture, _ *challenge.Review) { f.req.BaselineBundle = f.req.Inputs.Bundle }, false},
		{"duplicate review", "ambiguous_review", func(f *disputeFixture, r *challenge.Review) { f.req.Reviews = []challenge.Review{*r} }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := disputeSample(t, now)
			review := f.sign(t)
			tt.edit(f, &review)
			if tt.reSign {
				if err := attestation.Sign(&review, f.reviewer); err != nil {
					t.Fatal(err)
				}
			}
			f.req.Reviews = append(f.req.Reviews, review)
			reviewResult(t, f, tt.reason)
		})
	}
}

func TestChallengeReviewKeepsOtherObjections(t *testing.T) {
	f := disputeSample(t, now)
	signed := f.sign(t)
	f.req.Reviews = []challenge.Review{signed}
	second := f.req.Inputs.Challenges[0]
	second.Summary = private + " independent evidence"
	second.Verdict = acceptance.ChallengeRefutes
	if err := attestation.Sign(&second, f.objector); err != nil {
		t.Fatal(err)
	}
	f.req.Inputs.Challenges = append(f.req.Inputs.Challenges, second)
	s := reviewResult(t, f, "independent_correction_verified")
	if s.Counts.Challenges != 2 || len(s.Reviews) != 2 || s.Reviews[1].Number != 2 || s.Reviews[1].Status != "pending" ||
		s.Reviews[1].Reason != "signed_review_required" || !slices.Contains(s.Reasons, acceptance.BlockOpenChallenge) {
		t.Fatal("other same-claim objection was lost")
	}
	slices.Reverse(f.req.Inputs.Challenges)
	s = reviewResult(t, f, "signed_review_required")
	if s.Reviews[1].Status != "resolved" {
		t.Fatal("resolution followed argument position")
	}
	f.req.Inputs.Challenges = []acceptance.Challenge{second}
	reviewResult(t, f, "review_challenge_mismatch")
}

func TestChallengeReviewHoldsUnsupportedClaims(t *testing.T) {
	f := disputeSample(t, now)
	in := &f.req.Inputs
	p := in.Plan.Policy
	p.Claims[0].Verifiers = append(p.Claims[0].Verifiers, acceptance.VerifierSpec{Type: verifier.TypeConfig, Params: map[string]string{"path": "access.mode"}})
	plan, err := acceptance.Compile(in.Plan.Subject, p)
	if err != nil {
		t.Fatal(err)
	}
	in.Plan = plan
	in.Baseline = f.profile(t, f.req.BaselineBundle, f.baseline, now.Add(-4*time.Hour))
	f.rebuild(t)
	f.req.Authorization.PlanID = plan.PlanID
	f.req.Authorization.BaselineProfileID = in.Baseline.ProfileID
	f.req.Authorization.PolicyDigest = in.Baseline.PolicyDigest
	d := &in.Challenges[0]
	d.ProfileID = in.Baseline.ProfileID
	d.ReceiptHash = in.Baseline.Receipts[0].ReceiptHash
	if err := attestation.Sign(d, f.objector); err != nil {
		t.Fatal(err)
	}
	reviewResult(t, f, "unsupported_claim_verifier")
}

func TestChallengeReviewRequiresIntentAndReplay(t *testing.T) {
	f := disputeSample(t, now)
	r := f.sign(t)
	r.Action = "acknowledge_only"
	if err := attestation.Sign(&r, f.reviewer); err != nil {
		t.Fatal(err)
	}
	f.req.Reviews = []challenge.Review{r}
	reviewResult(t, f, "explicit_resolution_required")
	// A publisher may re-sign a profile with a later timestamp. Receipts
	// must also replay at the generation time authenticated by the profile.
	f.req.Inputs.Candidate.GeneratedAt = now.Add(-time.Minute).Format(time.RFC3339)
	if err := attestation.Sign(f.req.Inputs.Candidate, f.publisher); err != nil {
		t.Fatal(err)
	}
	reviewResult(t, f, "receipt_replay_mismatch")
}

func TestChallengeReviewRejectsCrossBinding(t *testing.T) {
	f := disputeSample(t, now)
	in := &f.req.Inputs
	d := &in.Challenges[0]
	d.ReceiptHash = in.Candidate.Receipts[0].ReceiptHash
	if err := attestation.Sign(d, f.objector); err != nil {
		t.Fatal(err)
	}
	if out, err := reviewsummary.Evaluate(f.req); err == nil || out.Accepted || len(out.JSON) != 0 {
		t.Fatal("wrong original receipt accepted")
	}
	d.ReceiptHash = in.Baseline.Receipts[0].ReceiptHash
	if err := attestation.Sign(d, f.objector); err != nil {
		t.Fatal(err)
	}
	f.req.BaselineBundle.Items[0].Payload.Ref = "private-ref"
	reviewResult(t, f, "evidence_bundle_invalid")
	f.req.Authorization = nil
	if out, err := reviewsummary.Evaluate(f.req); err == nil || out.Accepted {
		t.Fatal("untrusted correction accepted")
	}
}

func TestChallengeReviewPreservesSignedGateHistory(t *testing.T) {
	f := disputeSample(t, now)
	in := f.req.Inputs
	// Simulate the historical v1 projection. It must verify as preserved,
	// while a new gate from the same artifacts must hold the dispute.
	legacy, err := acceptance.Gate(in.Candidate, nil, nil, now.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	legacy.Challenges = in.Challenges
	legacy.Drift = []acceptance.DriftFinding{{Kind: acceptance.KindDriftOpenChallenge, ClaimID: in.Challenges[0].ClaimID, Reverifie: true}}
	if err := attestation.Sign(legacy, f.publisher); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var saved acceptance.GateReport
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	result, err := attestation.Verify(&saved, f.publisher.AsTrust())
	if err != nil || !result.Valid || !result.Trusted || saved.Final.Outcome != acceptance.OutcomeAccept {
		t.Fatal("lost historical verification")
	}
	current, err := acceptance.Gate(in.Candidate, nil, in.Challenges, now.Format(time.RFC3339))
	if err != nil || current.Final.Outcome != acceptance.OutcomeHold || current.Drift[0].Reverifie {
		t.Fatal("replayed historical automatic clearance")
	}
}
