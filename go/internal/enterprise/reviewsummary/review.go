// Package reviewsummary projects a newly computed, verified local gate
// into a closed vocabulary suitable for a CI log. It never accepts a
// previously rendered result or a candidate decision as the final gate.
package reviewsummary

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/challenge"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/drift"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	Schema           = "catchclaw.review-summary/v1"
	MaxChecks        = 2048
	MaxChallenges    = 64
	MaxKeys          = 32
	VisibleChecks    = 32
	MaxMarkdownBytes = 16 << 10
	MaxJSONBytes     = 64 << 10
)

// Request separates profile and challenge trust in local reviews. A strict
// release review instead uses the existing externally pinned grants.
type Request struct {
	Inputs          attestation.ReleaseInputs
	Authorization   *attestation.ReleaseAuthorization
	ReviewerTrust   []attestation.Trust
	BaselineBundle  *evidence.Bundle
	CorrectionTrust []attestation.Trust
	Reviews         []challenge.Review
}

// Output is produced as a single unit so both representations agree even
// across a policy expiry boundary. Accepted never authorizes a deployment.
type Output struct {
	JSON     []byte
	Markdown []byte
	Accepted bool
}

func validKeys(keys []attestation.Trust) bool {
	if len(keys) > MaxKeys {
		return false
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if len(k.Public) != ed25519.PublicKeySize || k.KeyID != attestation.KeyID(k.Public) || seen[k.KeyID] {
			return false
		}
		seen[k.KeyID] = true
	}
	return true
}

func trusted(t acceptance.Signable, keys []attestation.Trust) bool {
	if len(keys) == 0 || acceptance.VerifyEmbeddedSignature(t) != nil {
		return false
	}
	v, err := attestation.Verify(t, keys...)
	return err == nil && v.Valid && v.Trusted && !v.SelfSigned
}

func profileValid(p *acceptance.Profile, keys []attestation.Trust, at time.Time) bool {
	if p == nil || len(p.Claims) > MaxChecks || len(p.Claims) != len(p.Receipts) || len(p.Challenges) > MaxChallenges ||
		p.CheckIntegrity() != nil || !trusted(p, keys) || p.Policy.Validate() != nil ||
		!evidence.IsHash(p.PlanID) || !evidence.IsHash(p.BundleDigest) {
		return false
	}
	created, err := time.Parse(time.RFC3339, p.GeneratedAt)
	if err != nil || created.After(at) {
		return false
	}
	digest, err := evidence.HashValue(p.Policy)
	if err != nil || digest != p.PolicyDigest {
		return false
	}
	claims := map[string]acceptance.Claim{}
	for _, c := range p.Claims {
		if c.Validate() != nil || claims[c.ID].ID != "" {
			return false
		}
		claims[c.ID] = c
	}
	for _, receipt := range p.Receipts {
		c, ok := claims[receipt.ClaimID]
		if !ok || receipt.Schema != acceptance.ReceiptSchema || receipt.BundleDigest != p.BundleDigest ||
			!acceptance.ValidEvidence(string(receipt.Evidence)) || !acceptance.ValidSecurity(string(receipt.Security)) {
			return false
		}
		outcome, _ := acceptance.Adjudicate(c, p.Policy, receipt.Evidence, receipt.Security)
		if outcome != receipt.Outcome {
			return false
		}
		delete(claims, receipt.ClaimID)
	}
	coverage := acceptance.ComputeCoverage(p.Claims, p.Receipts)
	declaration, err := evidence.HashValue(p.Coverage)
	if err != nil {
		return false
	}
	computed, err := evidence.HashValue(coverage)
	if err != nil || declaration != computed {
		return false
	}
	candidate := acceptance.Decide(p.Policy, p.Claims, p.Receipts, nil, coverage, p.Decision.ComputedAt)
	return candidate.Outcome == p.Decision.Outcome
}

func challengeValid(c *acceptance.Challenge, in attestation.ReleaseInputs, keys []attestation.Trust) bool {
	if c.Schema != acceptance.ChallengeSchema || !trusted(c, keys) || !slices.Contains([]string{
		acceptance.ChallengeConfirms, acceptance.ChallengeDisagrees, acceptance.ChallengeInconclusive, acceptance.ChallengeRefutes}, c.Verdict) {
		return false
	}
	at, err := time.Parse(time.RFC3339, c.CreatedAt)
	if err != nil || at.After(in.At) {
		return false
	}
	for _, p := range []*acceptance.Profile{in.Candidate, in.Baseline} {
		if p != nil && p.ProfileID == c.ProfileID {
			r, ok := p.Receipt(c.ClaimID)
			return ok && r.ReceiptHash == c.ReceiptHash
		}
	}
	return false
}

func verifyInputs(req Request) (string, error) {
	in := req.Inputs
	if req.withCorrections() && (req.Authorization == nil || len(req.Reviews) > MaxChallenges ||
		!validKeys(req.CorrectionTrust) || !selfContained(in.Bundle)) {
		return "", errors.New("strict local correction inputs required")
	}
	if in.At.IsZero() || !validKeys(in.Trusted) || !validKeys(req.ReviewerTrust) ||
		!profileValid(in.Candidate, in.Trusted, in.At) || len(in.Challenges)+len(in.Candidate.Challenges) > MaxChallenges {
		return "", errors.New("verified local review inputs required")
	}
	mode := "local_signed"
	reviewers := req.ReviewerTrust
	if req.Authorization != nil {
		if len(reviewers) != 0 || !profileValid(in.Baseline, in.Trusted, in.At) || req.Authorization.CheckReleaseInputs(in) != nil {
			return "", errors.New("strict review input verification failed")
		}
		reviewers = in.Trusted
		mode = "strict_inputs"
	} else if in.Plan != nil || in.Overlay != nil || in.Bundle != nil || in.Baseline != nil {
		return "", errors.New("release inputs require separate authorization")
	}
	for _, claims := range [][]acceptance.Challenge{in.Candidate.Challenges, in.Challenges} {
		for i := range claims {
			if !challengeValid(&claims[i], in, reviewers) {
				return "", errors.New("challenge verification failed")
			}
		}
	}
	return mode, nil
}

// Evaluate authenticates inputs before comparison. No error string from a
// parser, signature verifier, policy, bundle or reviewer is made public.
func Evaluate(req Request) (Output, error) {
	mode, err := verifyInputs(req)
	if err != nil {
		return Output{}, err
	}
	in := req.Inputs
	var findings []acceptance.DriftFinding
	if in.Baseline != nil {
		comparison, err := drift.Compare(in.Baseline, in.Candidate, in.Bundle)
		if err != nil {
			return Output{}, errors.New("baseline comparison failed")
		}
		findings = comparison.Findings
	}
	pending, states, err := checkCorrections(req)
	if err != nil {
		return Output{}, err
	}
	gate, err := acceptance.Gate(in.Candidate, findings, pending, in.At.UTC().Format(time.RFC3339))
	if err != nil {
		return Output{}, errors.New("local gate could not be recomputed")
	}
	if len(pending) < len(in.Challenges) {
		// A correction can retire only the specific objection. A separate
		// release review is still mandatory. Never weaken a rejection.
		if gate.Final.Outcome != acceptance.OutcomeReject {
			gate.Final.Outcome = acceptance.OutcomeHold
		}
		gate.Final.Blockers = append(gate.Final.Blockers, acceptance.Blocker{Rule: independentRelease})
	}
	s := project(in.Candidate, gate, mode)
	s.Counts.Challenges += len(in.Challenges) - len(pending)
	s.Reviews = states
	return s.encode()
}
