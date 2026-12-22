package acceptance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Tool identifies the build that produced a profile.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Signature binds a profile body to an offline key. Nothing is hosted: the key,
// the profile and the verification result all stay with the publisher.
type Signature struct {
	KeyID       string `json:"key_id"`
	Algorithm   string `json:"algorithm"`
	PublicKey   string `json:"public_key,omitempty"`
	SignedAt    string `json:"signed_at"`
	Value       string `json:"value"`
	Digest      string `json:"digest"`
	TrustNote   string `json:"trust_note,omitempty"`
	Description string `json:"description,omitempty"`
}

// Profile is the signed acceptance record for one version of one subject.
type Profile struct {
	Schema       string         `json:"schema"`
	ProfileID    string         `json:"profile_id"`
	GeneratedAt  string         `json:"generated_at"`
	Tool         Tool           `json:"tool"`
	PlanID       string         `json:"plan_id"`
	Policy       Policy         `json:"policy"`
	PolicyDigest string         `json:"policy_digest"`
	BundleDigest string         `json:"bundle_digest,omitempty"`
	Subject      Subject        `json:"subject"`
	Claims       []Claim        `json:"claims"`
	Receipts     []Receipt      `json:"receipts"`
	Coverage     Coverage       `json:"coverage"`
	Decision     Decision       `json:"decision"`
	Drift        []DriftFinding `json:"drift,omitempty"`
	Challenges   []Challenge    `json:"challenges,omitempty"`
	Signature    *Signature     `json:"signature,omitempty"`
	TrialBudget  int            `json:"trial_budget,omitempty"`
	Seed         string         `json:"seed,omitempty"`
	Warnings     []string       `json:"warnings,omitempty"`
	Notes        string         `json:"notes,omitempty"`
}

// Challenge is a signed, attachable objection to one receipt. A challenge never
// deletes a decision: it records who disputed it, with what evidence, and forces
// a fresh gate evaluation.
type Challenge struct {
	Schema      string     `json:"schema"`
	ProfileID   string     `json:"profile_id"`
	ClaimID     string     `json:"claim_id"`
	ReceiptHash string     `json:"receipt_hash,omitempty"`
	Verdict     string     `json:"verdict"`
	Summary     string     `json:"summary"`
	Evidence    Evidence   `json:"evidence"`
	Security    Security   `json:"security"`
	Fixture     string     `json:"fixture,omitempty"`
	EvidenceIDs []string   `json:"evidence_ids,omitempty"`
	Actor       string     `json:"actor"`
	CreatedAt   string     `json:"created_at"`
	Signature   *Signature `json:"signature,omitempty"`
}

// Challenge verdict values.
const (
	ChallengeConfirms     = "confirms"
	ChallengeRefutes      = "refutes"
	ChallengeInconclusive = "inconclusive"
	ChallengeDisagrees    = "disagrees_with_fixture"
)

// ErrSignature reports a profile that does not match its own signature.
var ErrSignature = errors.New("acceptance: signature verification failed")

// BuildProfile evaluates a plan against a bundle and assembles the record.
func BuildProfile(ctx context.Context, plan *Plan, bundle *evidence.Bundle, registry *Registry, opts Options, tool Tool) (*Profile, error) {
	index := Index(bundle)
	evaluation, err := Evaluate(ctx, plan, index, registry, opts)
	if err != nil {
		return nil, err
	}
	coverage := ComputeCoverage(plan.Claims, evaluation.Receipts)
	decision := Decide(plan.Policy, plan.Claims, evaluation.Receipts, nil, coverage, opts.Clock())
	policyDigest, err := evidence.HashValue(plan.Policy)
	if err != nil {
		return nil, err
	}
	profile := &Profile{
		Schema:       ProfileSchema,
		GeneratedAt:  opts.Clock(),
		Tool:         tool,
		PlanID:       plan.PlanID,
		Policy:       plan.Policy,
		PolicyDigest: policyDigest,
		BundleDigest: indexDigest(bundle),
		Subject:      plan.Subject,
		Claims:       append([]Claim(nil), plan.Claims...),
		Receipts:     evaluation.Receipts,
		Coverage:     coverage,
		Decision:     decision,
		TrialBudget:  opts.TrialBudget,
		Seed:         opts.Seed,
		Warnings:     dedupeNonEmpty(evaluation.Warnings),
	}
	if profile.Receipts == nil {
		profile.Receipts = []Receipt{}
	}
	id, err := profile.digest()
	if err != nil {
		return nil, err
	}
	profile.ProfileID = id
	return profile, nil
}

func indexDigest(bundle *evidence.Bundle) string {
	if bundle == nil {
		return ""
	}
	digest, err := bundle.Digest()
	if err != nil {
		return ""
	}
	return digest
}

// digest is the profile identity: everything except the id, timestamp and
// signature. Signing a profile therefore covers the decision and every receipt.
func (p Profile) digest() (string, error) {
	body := p
	body.ProfileID = ""
	body.GeneratedAt = ""
	body.Signature = nil
	return evidence.HashValue(body)
}

// BodyForSignature returns the canonical bytes a signature covers. GeneratedAt
// stays in the signed body so a publisher cannot backdate a profile after signing.
func (p Profile) BodyForSignature() ([]byte, error) {
	body := p
	body.ProfileID = ""
	body.Signature = nil
	return evidence.CanonicalValue(body)
}

// CheckIntegrity recomputes the profile identity and every receipt hash.
func (p Profile) CheckIntegrity() error {
	if p.Schema != ProfileSchema {
		return fmt.Errorf("%w: unsupported profile schema %q", ErrProfile, p.Schema)
	}
	if parseTime(p.GeneratedAt).IsZero() {
		return fmt.Errorf("%w: profile generation time is missing or invalid", ErrProfile)
	}
	if !evidence.IsHash(p.ProfileID) {
		return fmt.Errorf("%w: profile id is missing or malformed", ErrProfile)
	}
	expected, err := p.digest()
	if err != nil {
		return err
	}
	if p.ProfileID != "" && p.ProfileID != expected {
		return fmt.Errorf("%w: profile id %s does not match content hash %s", ErrProfile, evidence.ShortHash(p.ProfileID), evidence.ShortHash(expected))
	}
	for _, receipt := range p.Receipts {
		if !evidence.IsHash(receipt.ReceiptHash) {
			return fmt.Errorf("%w: receipt %s has a missing or malformed hash", ErrProfile, receipt.ClaimID)
		}
		hash, err := receipt.digest()
		if err != nil {
			return err
		}
		if hash != receipt.ReceiptHash {
			return fmt.Errorf("%w: receipt %s was modified after evaluation", ErrProfile, receipt.ClaimID)
		}
	}
	return nil
}

// digest computes the receipt hash over everything except the hash field.
func (r Receipt) digest() (string, error) {
	body := r
	body.ReceiptHash = ""
	body.EvaluatedAt = ""
	return evidence.HashValue(body)
}

// SaveProfile writes a profile as JSON.
func (p *Profile) SaveProfile(path string) error {
	if p.Schema == "" {
		p.Schema = ProfileSchema
	}
	if err := p.CheckIntegrity(); err != nil {
		return err
	}
	return saveJSON(path, p)
}

// LoadProfile reads a profile document.
func LoadProfile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var profile Profile
	if err := parseJSON(data, &profile, path); err != nil {
		return nil, err
	}
	if profile.Schema == "" {
		profile.Schema = ProfileSchema
	}
	if profile.Receipts == nil {
		profile.Receipts = []Receipt{}
	}
	return &profile, nil
}

// LoadProfileOptional returns nil without an error when the file is absent.
func LoadProfileOptional(path string) (*Profile, error) {
	profile, err := LoadProfile(path)
	if err == nil {
		return profile, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return nil, err
}

// Receipt returns the receipt for a claim.
func (p Profile) Receipt(claimID string) (Receipt, bool) {
	for _, receipt := range p.Receipts {
		if receipt.ClaimID == claimID {
			return receipt, true
		}
	}
	return Receipt{}, false
}

// Claim returns the published claim statement so a challenger can re-run it
// without access to the original plan file.
func (p Profile) Claim(claimID string) (Claim, bool) {
	for _, claim := range p.Claims {
		if claim.ID == claimID {
			return claim, true
		}
	}
	return Claim{}, false
}

// Explain renders the reviewer-facing explanation for a profile.
func (p Profile) Explain() string {
	var builder strings.Builder
	builder.WriteString(fmt.Sprintf("%s %s (%s)\n", p.Subject.Name, p.Subject.Version, evidence.ShortHash(p.ProfileID)))
	builder.WriteString(fmt.Sprintf("policy: %s  plan: %s  bundle: %s\n", p.Policy.Name, evidence.ShortHash(p.PlanID), evidence.ShortHash(p.BundleDigest)))
	builder.WriteString(fmt.Sprintf("decision: %s\n", p.Decision.Outcome.Label()))
	for _, reason := range p.Decision.Reasons {
		builder.WriteString("  - " + reason + "\n")
	}
	if len(p.Decision.Blockers) > 0 {
		builder.WriteString("blockers:\n")
		for _, blocker := range p.Decision.Blockers {
			builder.WriteString(fmt.Sprintf("  * [%s] %s %s\n", blocker.Rule, blocker.ClaimID, blocker.Detail))
		}
	}
	if len(p.Decision.Conditions) > 0 {
		builder.WriteString("conditions:\n")
		for _, condition := range p.Decision.Conditions {
			builder.WriteString("  - " + condition + "\n")
		}
	}
	if len(p.Decision.FollowUps) > 0 {
		builder.WriteString("follow-ups:\n")
		for _, followUp := range p.Decision.FollowUps {
			builder.WriteString("  - " + followUp + "\n")
		}
	}
	if len(p.Drift) > 0 {
		builder.WriteString("drift:\n")
		for _, finding := range p.Drift {
			builder.WriteString(fmt.Sprintf("  - %s %s: %s\n", finding.Kind, finding.ClaimID, finding.Detail))
		}
	}
	builder.WriteString("receipts:\n")
	for _, receipt := range p.Receipts {
		builder.WriteString(fmt.Sprintf("  %s [%s]\n", receipt.ClaimID, receipt.Outcome))
		builder.WriteString(fmt.Sprintf("    axes: %s\n", Label(receipt.Evidence, receipt.Security)))
		for _, line := range receipt.Explain {
			builder.WriteString("    - " + line + "\n")
		}
		if len(receipt.EvidenceIDs) > 0 {
			builder.WriteString("    evidence: " + strings.Join(shortIDs(receipt.EvidenceIDs), ", ") + "\n")
		}
		if len(receipt.Conflicts) > 0 {
			for _, conflict := range receipt.Conflicts {
				builder.WriteString(fmt.Sprintf("    conflict[%s] %s\n", conflict.Kind, conflict.Detail))
			}
		}
		if receipt.Trials != nil {
			builder.WriteString(fmt.Sprintf("    trials: %d runs / %d clusters, rate %.3f, upper %.3f (%s)\n",
				receipt.Trials.Total, receipt.Trials.Clusters, receipt.Trials.Rate, receipt.Trials.UpperBound, receipt.Trials.Pooling))
		}
		if len(receipt.Pins) > 0 {
			for _, pin := range receipt.Pins {
				builder.WriteString(fmt.Sprintf("    pin[%s] %s = %s\n", pin.Kind, pin.Ref, evidence.ShortHash(pin.Digest)))
			}
		}
	}
	if p.Signature != nil {
		builder.WriteString(fmt.Sprintf("signed by %s (%s) at %s\n", p.Signature.KeyID, p.Signature.Algorithm, p.Signature.SignedAt))
	}
	if len(p.Warnings) > 0 {
		builder.WriteString("warnings:\n")
		for _, warning := range p.Warnings {
			builder.WriteString("  ! " + warning + "\n")
		}
	}
	return builder.String()
}

func shortIDs(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, evidence.ShortHash(strings.TrimPrefix(id, "ev_")))
	}
	return out
}
