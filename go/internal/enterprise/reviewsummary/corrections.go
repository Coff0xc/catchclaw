package reviewsummary

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/challenge"
)

const independentRelease = "independent_release_review_required"

type reviewState struct {
	Number int    `json:"number"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

func (req Request) withCorrections() bool {
	return req.BaselineBundle != nil || len(req.CorrectionTrust) > 0 || len(req.Reviews) > 0
}

func dispute(c acceptance.Challenge) bool {
	return c.Verdict == acceptance.ChallengeRefutes || c.Verdict == acceptance.ChallengeDisagrees
}

// PrepareCorrection returns only the difference. Preparing, viewing or
// re-exporting this document cannot resolve an objection.
func PrepareCorrection(req Request) (challenge.Correction, error) {
	var none challenge.Correction
	if req.Authorization == nil || req.BaselineBundle == nil || len(req.Reviews) != 0 ||
		len(req.Inputs.Challenges) != 1 || !dispute(req.Inputs.Challenges[0]) {
		return none, errors.New("single_baseline_dispute_required")
	}
	if _, err := verifyInputs(req); err != nil {
		return none, errors.New("verified_inputs_required")
	}
	delta, reason := compare(req).correction(req.Inputs.Challenges[0])
	if reason != "" {
		return none, errors.New(reason)
	}
	return delta, nil
}

// The operator supplies a separate public key and a role grant. Both the
// review time and the current verification time must fall in the grant.
// A different key for the same person is not an independent reviewer.
func reviewer(req Request, d acceptance.Challenge, keyID string, at time.Time) (string, string) {
	pinned := false
	for _, k := range req.CorrectionTrust {
		if k.KeyID == keyID {
			pinned = true
		}
	}
	if !pinned {
		return "", "review_key_not_pinned"
	}
	if keyID == d.Signature.KeyID || keyID == req.Inputs.Baseline.Signature.KeyID ||
		keyID == req.Inputs.Candidate.Signature.KeyID {
		return "", "reviewer_not_independent"
	}
	var actor string
	for _, g := range req.Authorization.Grants {
		if g.KeyID != keyID || at.Before(g.NotBefore) || !at.Before(g.ExpiresAt) {
			continue
		}
		if g.Role != attestation.RoleChallengeReviewer {
			return "", "reviewer_not_independent"
		}
		if actor != "" && actor != g.Principal {
			return "", "reviewer_grant_invalid"
		}
		actor = g.Principal
	}
	if strings.TrimSpace(actor) == "" {
		return "", "reviewer_grant_invalid"
	}
	same := func(other string) bool { return strings.EqualFold(strings.TrimSpace(actor), strings.TrimSpace(other)) }
	if same(d.Actor) {
		return "", "reviewer_not_independent"
	}
	for _, g := range req.Authorization.Grants {
		if (g.KeyID == req.Inputs.Baseline.Signature.KeyID || g.KeyID == req.Inputs.Candidate.Signature.KeyID ||
			g.KeyID == d.Signature.KeyID) && same(g.Principal) {
			return "", "reviewer_not_independent"
		}
	}
	return actor, ""
}

// SignCorrection requires the human-reviewed draft to match a fresh
// reconstruction before the signing key is used. No raw observations,
// principals or private key metadata are copied into the review.
func SignCorrection(req Request, draft challenge.Correction, key *attestation.Key) (*challenge.Review, error) {
	expected, err := PrepareCorrection(req)
	if err != nil {
		return nil, err
	}
	if draft != expected {
		return nil, errors.New("reviewed_difference_mismatch")
	}
	if key == nil || len(key.Private) != ed25519.PrivateKeySize || len(key.Public) != ed25519.PublicKeySize {
		return nil, errors.New("review_key_required")
	}
	at := req.Inputs.At.UTC()
	if _, reason := reviewer(req, req.Inputs.Challenges[0], key.KeyID, at); reason != "" {
		return nil, errors.New(reason)
	}
	r := &challenge.Review{Schema: challenge.ReviewSchema, Action: challenge.ResolveCorrection,
		Correction: draft, ReviewerKeyID: key.KeyID, ReviewedAt: at.Format(time.RFC3339Nano)}
	if err := attestation.Sign(r, key); err != nil {
		return nil, errors.New("review_signing_failed")
	}
	r.Signature.Description = ""
	if reason := checkReview(req, req.Inputs.Challenges[0], expected, *r); reason != "" {
		return nil, errors.New(reason)
	}
	return r, nil
}

func checkReview(req Request, d acceptance.Challenge, expected challenge.Correction, r challenge.Review) string {
	if r.Signature == nil {
		return "unsigned_review"
	}
	if r.Schema != challenge.ReviewSchema || r.ReviewerKeyID != r.Signature.KeyID ||
		acceptance.VerifyEmbeddedSignature(&r) != nil {
		return "invalid_review_signature"
	}
	if r.Action != challenge.ResolveCorrection {
		return "explicit_resolution_required"
	}
	if r.Correction != expected {
		return "reviewed_difference_mismatch"
	}
	when, err := time.Parse(time.RFC3339, r.ReviewedAt)
	generated, _ := time.Parse(time.RFC3339, req.Inputs.Candidate.GeneratedAt)
	if err != nil || when.Before(generated) || when.After(req.Inputs.At) {
		return "review_time_invalid"
	}
	var principal string
	for _, at := range []time.Time{when, req.Inputs.At} {
		actor, reason := reviewer(req, d, r.ReviewerKeyID, at)
		if reason != "" {
			return reason
		}
		signer, err := req.Authorization.VerifyReleaseSigner(&r, req.CorrectionTrust, attestation.RoleChallengeReviewer, at)
		if err != nil || !signer.Authorized || signer.Principal != actor || principal != "" && principal != actor {
			return "reviewer_grant_invalid"
		}
		principal = actor
	}
	return ""
}

type disputeID struct{ digest, key string }

// Only explicit, signed baseline disputes are eligible. Embedded objections
// remain part of the signed candidate and are always evaluated by Gate.
func checkCorrections(req Request) ([]acceptance.Challenge, []reviewState, error) {
	all := req.Inputs.Challenges
	if !req.withCorrections() {
		return all, nil, nil
	}
	occurrences := map[disputeID]int{}
	for _, d := range all {
		if dispute(d) {
			occurrences[disputeID{d.Signature.Digest, d.Signature.KeyID}]++
		}
	}
	if len(occurrences) == 0 {
		return nil, nil, errors.New("signed_dispute_required")
	}
	byID := map[disputeID][]challenge.Review{}
	unmatched := false
	for _, r := range req.Reviews {
		id := disputeID{r.Correction.ChallengeDigest, r.Correction.ChallengerKeyID}
		if occurrences[id] == 0 {
			unmatched = true
		}
		byID[id] = append(byID[id], r)
	}
	diff := compare(req)
	var pending []acceptance.Challenge
	var states []reviewState
	for i, d := range all {
		if !dispute(d) {
			pending = append(pending, d)
			continue
		}
		id := disputeID{d.Signature.Digest, d.Signature.KeyID}
		reviews := byID[id]
		expected, reason := diff.correction(d)
		if reason == "" {
			switch {
			case unmatched:
				reason = "review_challenge_mismatch"
			case occurrences[id] != 1 || len(reviews) > 1:
				reason = "ambiguous_review"
			case len(reviews) == 0:
				reason = "signed_review_required"
			default:
				reason = checkReview(req, d, expected, reviews[0])
			}
		}
		if reason != "" {
			pending = append(pending, d)
			states = append(states, reviewState{Number: i + 1, Status: "pending", Reason: reason})
		} else {
			states = append(states, reviewState{Number: i + 1, Status: "resolved", Reason: "independent_correction_verified"})
		}
	}
	return pending, states, nil
}
