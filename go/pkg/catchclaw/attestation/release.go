package attestation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const releaseAuthorizationSchema = "catchclaw.release-authorization/v1"

// ReleaseRole limits a key to a role in the release decision.
type ReleaseRole string

const (
	RoleCandidatePublisher ReleaseRole = "candidate_publisher"
	RoleBaselinePublisher  ReleaseRole = "baseline_publisher"
	RoleChallengeReviewer  ReleaseRole = "challenge_reviewer"
)

// ReleaseGrant is issued by the operator separately from the artifacts it authorizes.
type ReleaseGrant struct {
	KeyID     string      `json:"key_id"`
	Principal string      `json:"principal"`
	Role      ReleaseRole `json:"role"`
	NotBefore time.Time   `json:"not_before"`
	ExpiresAt time.Time   `json:"expires_at"`
}

// ReleaseAuthorization is operator-controlled configuration. A profile or plan
// cannot supply its own authorization policy, policy digest or accepted baseline.
type ReleaseAuthorization struct {
	Schema            string         `json:"schema"`
	ProductID         string         `json:"product_id"`
	SubjectName       string         `json:"subject_name"`
	PlanID            string         `json:"plan_id"`
	PolicyDigest      string         `json:"policy_digest"`
	BaselineProfileID string         `json:"baseline_profile_id"`
	Grants            []ReleaseGrant `json:"grants"`
}

// LoadReleaseAuthorization decodes the operator's versioned authorization file.
func LoadReleaseAuthorization(path string) (*ReleaseAuthorization, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	canonical, err := evidence.Canonical(raw)
	if err != nil {
		return nil, fmt.Errorf("release authorization: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	var policy ReleaseAuthorization
	if err := decoder.Decode(&policy); err != nil {
		return nil, fmt.Errorf("release authorization: %w", err)
	}
	if err := policy.validate(); err != nil {
		return nil, err
	}
	return &policy, nil
}

func (a ReleaseAuthorization) validate() error {
	if a.Schema != releaseAuthorizationSchema {
		return fmt.Errorf("release authorization: unsupported schema %q", a.Schema)
	}
	if strings.TrimSpace(a.ProductID) == "" || strings.TrimSpace(a.SubjectName) == "" {
		return fmt.Errorf("release authorization: product id and subject name are required")
	}
	if !evidence.IsHash(a.PlanID) || !evidence.IsHash(a.PolicyDigest) || !evidence.IsHash(a.BaselineProfileID) {
		return fmt.Errorf("release authorization: valid plan, policy and accepted baseline digests are required")
	}
	roles := make(map[ReleaseRole]bool)
	for _, grant := range a.Grants {
		switch grant.Role {
		case RoleCandidatePublisher, RoleBaselinePublisher, RoleChallengeReviewer:
			roles[grant.Role] = true
		default:
			return fmt.Errorf("release authorization: unsupported signer role %q", grant.Role)
		}
		if strings.TrimSpace(grant.KeyID) == "" || strings.TrimSpace(grant.Principal) == "" ||
			grant.NotBefore.IsZero() || !grant.NotBefore.Before(grant.ExpiresAt) {
			return fmt.Errorf("release authorization: each grant needs a key, principal and valid time interval")
		}
	}
	if !roles[RoleCandidatePublisher] || !roles[RoleBaselinePublisher] {
		return fmt.Errorf("release authorization: candidate and baseline publisher grants are required")
	}
	return nil
}

// ReleaseSigner distinguishes known-key signature validity from current release
// authorization. Principal comes from the external grant, never signed metadata.
type ReleaseSigner struct {
	Verification *Result
	Authorized   bool
	Principal    string
}

// VerifyReleaseSigner checks the signature and, independently, the grant for a
// key, role and current time. The caller supplies trust anchors independently.
func (a ReleaseAuthorization) VerifyReleaseSigner(target acceptance.Signable, trusted []Trust, role ReleaseRole, at time.Time) (ReleaseSigner, error) {
	for _, key := range trusted {
		if KeyID(key.Public) != key.KeyID {
			return ReleaseSigner{}, fmt.Errorf("release authorization: trust entry key id does not match its public key")
		}
	}
	result, err := Verify(target, trusted...)
	if err == nil && !result.Valid && len(trusted) != 0 {
		// Report a valid embedded signature independently of key recognition.
		result, err = Verify(target)
	}
	if err != nil {
		return ReleaseSigner{}, err
	}
	signer := ReleaseSigner{Verification: result}
	if !result.Valid || !result.Trusted || at.IsZero() {
		return signer, nil
	}
	for _, grant := range a.Grants {
		if grant.KeyID != result.KeyID || grant.Role != role || at.Before(grant.NotBefore) || !at.Before(grant.ExpiresAt) {
			continue
		}
		if signer.Authorized && signer.Principal != grant.Principal {
			return ReleaseSigner{}, fmt.Errorf("release authorization: conflicting principals for an active grant")
		}
		signer.Authorized = true
		signer.Principal = grant.Principal
	}
	return signer, nil
}

// ReleaseInputs are supplied independently of the authorization policy. The
// exact candidate evidence normalized by the acceptance run is required.
type ReleaseInputs struct {
	Plan       *acceptance.Plan
	Overlay    *acceptance.Overlay
	Candidate  *acceptance.Profile
	Baseline   *acceptance.Profile
	Bundle     *evidence.Bundle
	Challenges []acceptance.Challenge
	Trusted    []Trust
	At         time.Time
}

// CheckReleaseInputs verifies authorization and binds the inputs used by a strict
// gate. Callers must only run drift comparison and gate evaluation after success.
func (a ReleaseAuthorization) CheckReleaseInputs(input ReleaseInputs) error {
	if err := a.validate(); err != nil {
		return err
	}
	if input.Plan == nil || input.Candidate == nil || input.Baseline == nil || input.Bundle == nil ||
		len(input.Trusted) == 0 || input.At.IsZero() {
		return fmt.Errorf("strict gate requires a plan, candidate, accepted baseline, candidate bundle, trusted keys and evaluation time")
	}
	if err := input.Plan.CheckIdentity(); err != nil {
		return err
	}
	if input.Plan.PlanID != a.PlanID {
		return fmt.Errorf("strict gate requires the pinned plan")
	}
	if err := input.Plan.CheckOverlay(input.Overlay); err != nil {
		return err
	}
	if err := a.checkProfile(input.Candidate, input, RoleCandidatePublisher); err != nil {
		return fmt.Errorf("strict gate candidate: %w", err)
	}
	if err := a.checkProfile(input.Baseline, input, RoleBaselinePublisher); err != nil {
		return fmt.Errorf("strict gate baseline: %w", err)
	}
	if input.Baseline.ProfileID != a.BaselineProfileID || input.Baseline.Decision.Outcome != acceptance.OutcomeAccept {
		return fmt.Errorf("strict gate baseline is not the pinned accepted profile")
	}
	baselineAt, _ := time.Parse(time.RFC3339, strings.TrimSpace(input.Baseline.GeneratedAt))
	candidateAt, _ := time.Parse(time.RFC3339, strings.TrimSpace(input.Candidate.GeneratedAt))
	if baselineAt.After(candidateAt) {
		return fmt.Errorf("strict gate baseline must not be newer than the candidate")
	}
	if err := checkPlanProjection(input.Plan, input.Candidate); err != nil {
		return err
	}
	if err := checkCandidateBundle(input.Bundle, input.Candidate); err != nil {
		return err
	}
	for _, challenge := range input.Candidate.Challenges {
		if err := a.checkChallenge(&challenge, input); err != nil {
			return err
		}
	}
	for _, challenge := range input.Challenges {
		if err := a.checkChallenge(&challenge, input); err != nil {
			return err
		}
	}
	return nil
}

func (a ReleaseAuthorization) checkProfile(profile *acceptance.Profile, input ReleaseInputs, role ReleaseRole) error {
	if err := profile.CheckIntegrity(); err != nil {
		return err
	}
	if profile.Subject.ProductID != a.ProductID || profile.Subject.Name != a.SubjectName {
		return fmt.Errorf("profile subject is outside the release authorization")
	}
	createdAt, _ := time.Parse(time.RFC3339, strings.TrimSpace(profile.GeneratedAt))
	if createdAt.After(input.At) {
		return fmt.Errorf("profile generation time is after the gate evaluation")
	}
	digest, err := evidence.HashValue(profile.Policy)
	if err != nil {
		return err
	}
	if digest != profile.PolicyDigest || digest != a.PolicyDigest {
		return fmt.Errorf("profile policy does not match the authorized policy digest")
	}
	_, err = a.requireSigner(profile, input, role)
	return err
}

func (a ReleaseAuthorization) requireSigner(target acceptance.Signable, input ReleaseInputs, role ReleaseRole) (string, error) {
	signer, err := a.VerifyReleaseSigner(target, input.Trusted, role, input.At)
	if err != nil {
		return "", err
	}
	if !signer.Verification.Valid || !signer.Verification.Trusted {
		return "", fmt.Errorf("signature was not verified by a trusted key: %s", signer.Verification.Reason)
	}
	if !signer.Authorized {
		return "", fmt.Errorf("trusted signer %s has no active %s grant", signer.Verification.KeyID, role)
	}
	return signer.Principal, nil
}

func checkPlanProjection(plan *acceptance.Plan, profile *acceptance.Profile) error {
	if profile.PlanID != plan.PlanID {
		return fmt.Errorf("strict gate candidate references a different plan")
	}
	type projection struct {
		Subject acceptance.Subject
		Policy  acceptance.Policy
		Claims  []acceptance.Claim
	}
	compiled, err := evidence.HashValue(projection{plan.Subject, plan.Policy, plan.Claims})
	if err != nil {
		return err
	}
	published, err := evidence.HashValue(projection{profile.Subject, profile.Policy, profile.Claims})
	if err != nil {
		return err
	}
	if compiled != published {
		return fmt.Errorf("strict gate candidate subject, policy or claims do not match the compiled plan")
	}
	return nil
}

func checkCandidateBundle(bundle *evidence.Bundle, candidate *acceptance.Profile) error {
	if err := bundle.Validate(); err != nil {
		return fmt.Errorf("strict gate candidate evidence: %w", err)
	}
	if strings.TrimSpace(bundle.Subject) != strings.TrimSpace(candidate.Subject.Name+" "+candidate.Subject.Version) {
		return fmt.Errorf("strict gate candidate evidence subject does not match the candidate")
	}
	digest, err := bundle.Digest()
	if err != nil {
		return err
	}
	if digest != candidate.BundleDigest {
		return fmt.Errorf("strict gate candidate evidence digest does not match the signed profile")
	}
	evidenceIDs := make(map[string]bool, len(bundle.Items))
	for _, item := range bundle.Items {
		evidenceIDs[item.ID] = true
	}
	claims := make(map[string]bool, len(candidate.Claims))
	for _, claim := range candidate.Claims {
		claims[claim.ID] = true
	}
	for _, receipt := range candidate.Receipts {
		if !claims[receipt.ClaimID] || receipt.BundleDigest != digest {
			return fmt.Errorf("strict gate receipt %q is not bound to the candidate claims and evidence", receipt.ClaimID)
		}
		delete(claims, receipt.ClaimID)
		for _, id := range receipt.EvidenceIDs {
			if !evidenceIDs[id] {
				return fmt.Errorf("strict gate receipt %q references absent candidate evidence", receipt.ClaimID)
			}
		}
	}
	if len(claims) != 0 {
		return fmt.Errorf("strict gate candidate is missing receipts for compiled claims")
	}
	return nil
}

func (a ReleaseAuthorization) checkChallenge(challenge *acceptance.Challenge, input ReleaseInputs) error {
	principal, err := a.requireSigner(challenge, input, RoleChallengeReviewer)
	if err != nil {
		return fmt.Errorf("strict gate challenge: %w", err)
	}
	if challenge.Actor != principal {
		return fmt.Errorf("strict gate challenge actor does not match the reviewer grant")
	}
	createdAt, err := time.Parse(time.RFC3339, challenge.CreatedAt)
	if err != nil || createdAt.After(input.At) {
		return fmt.Errorf("strict gate challenge has an invalid creation time")
	}
	for _, profile := range []*acceptance.Profile{input.Candidate, input.Baseline} {
		if challenge.ProfileID == profile.ProfileID {
			if receipt, ok := profile.Receipt(challenge.ClaimID); ok && receipt.ReceiptHash == challenge.ReceiptHash {
				return nil
			}
		}
	}
	return fmt.Errorf("strict gate challenge does not reference a candidate or accepted baseline receipt")
}
