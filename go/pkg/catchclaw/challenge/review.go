package challenge

import (
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	ReviewSchema      = "catchclaw.challenge-review/v1"
	ResolveCorrection = "resolve_this_dispute"
	CorrectionSchema  = "catchclaw.challenge-correction/v1"
)

// EvidenceReference binds the signed profile body (including its creation
// time), issuing key, receipt, cited item and the selected value. A receipt
// alone would also change on unrelated edits to the same bundle.
type EvidenceReference struct {
	ProfileID           string `json:"profile_id"`
	ProfileDigest       string `json:"profile_digest"`
	PublisherKeyID      string `json:"publisher_key_id"`
	BundleDigest        string `json:"bundle_digest"`
	ReceiptHash         string `json:"receipt_hash"`
	ItemID              string `json:"item_id"`
	SelectedValueDigest string `json:"selected_value_digest"`
}

// Correction is the local, unsigned difference for one signed objection.
// It contains no configuration values. Its hashes can still be sensitive.
type Correction struct {
	Schema          string            `json:"schema"`
	ChallengeDigest string            `json:"challenge_digest"`
	ChallengerKeyID string            `json:"challenger_key_id"`
	PlanID          string            `json:"plan_id"`
	PolicyDigest    string            `json:"policy_digest"`
	ClaimDigest     string            `json:"claim_digest"`
	FieldDigest     string            `json:"field_digest"`
	Original        EvidenceReference `json:"original"`
	Corrected       EvidenceReference `json:"corrected"`
}

// Review is a detached statement that an independent reviewer checked this
// exact correction. Signature integrity alone confers no review authority.
type Review struct {
	Action        string                `json:"action"`
	Schema        string                `json:"schema"`
	Correction    Correction            `json:"correction"`
	ReviewerKeyID string                `json:"reviewer_key_id"`
	ReviewedAt    string                `json:"reviewed_at"`
	Signature     *acceptance.Signature `json:"signature,omitempty"`
}

var _ acceptance.Signable = (*Review)(nil)

// BodyForSignature includes the review time and key in the signed statement.
// The signature envelope and its display metadata are never decision inputs.
func (r Review) BodyForSignature() ([]byte, error) {
	r.Signature = nil
	return evidence.CanonicalValue(r)
}

func (r Review) GetSignature() *acceptance.Signature   { return r.Signature }
func (r *Review) SetSignature(s *acceptance.Signature) { r.Signature = s }
func (r *Review) SetKeyInfo(algorithm, keyID, publicKey, signedAt string) {
	r.Signature = &acceptance.Signature{Algorithm: algorithm, KeyID: keyID, PublicKey: publicKey, SignedAt: signedAt}
}
