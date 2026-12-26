// Package profilereview reproduces a synthetic, signed acceptance run using
// independent recipient inputs. It never authorizes a release or changes
// the submitted files.
package profilereview

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	PolicySchema   = "catchclaw.profile-review-policy/v1"
	ManifestSchema = "catchclaw.profile-review-directory/v1"
	ResultSchema   = "catchclaw.profile-review/v1"

	Packed        = "packed"
	Reproduced    = "reproduced"
	Different     = "different"
	SignatureOnly = "signature_only"
	Rejected      = "rejected"

	maxClaims  = 256
	maxItems   = 8192
	maxProfile = 16 << 20
	maxNotes   = 256 << 10
	maxKey     = 16 << 10

	manifestName = "manifest.json"
	profileName  = "profile.json"
	bundleName   = "evidence.json"
	semanticName = "semantics.json"
)

// Policy belongs to the reviewer. A directory cannot supply these values
// for its own review. The authorization window applies to reading today,
// separately from the historical evaluation time in the signed profile.
type Policy struct {
	Schema             string    `json:"schema"`
	Mode               string    `json:"mode"`
	PlanID             string    `json:"plan_id"`
	ProfileID          string    `json:"profile_id"`
	ManifestDigest     string    `json:"manifest_digest"`
	ProductID          string    `json:"product_id"`
	SubjectName        string    `json:"subject_name"`
	KeyID              string    `json:"key_id"`
	Principal          string    `json:"principal"`
	PublisherVersion   string    `json:"publisher_version"`
	ReviewerVersion    string    `json:"reviewer_version"`
	PromptfooMapDigest string    `json:"promptfoo_map_digest,omitempty"`
	ValidFrom          time.Time `json:"valid_from"`
	ValidUntil         time.Time `json:"valid_until"`
	RevokedAt          time.Time `json:"revoked_at,omitzero"`
}

type manifest struct {
	Schema    string `json:"schema"`
	Mode      string `json:"mode"`
	Profile   string `json:"profile_sha256"`
	Bundle    string `json:"evidence_sha256"`
	Semantics string `json:"semantics_sha256,omitempty"`
}

func (m manifest) valid() bool {
	return m.Schema == ManifestSchema && m.Mode == "synthetic" &&
		evidence.IsHash(m.Profile) && evidence.IsHash(m.Bundle) &&
		(m.Semantics == "" || evidence.IsHash(m.Semantics))
}

type PackRequest struct {
	Profile, Bundle, Semantics, Out string
}

type Request struct {
	Dir, Plan, Policy, Trust string
	Now                      time.Time
}

// ClaimResult refers to the one-based receipt index in the supplied profile.
// Raw claim identifiers, producer strings and sensitive payloads stay local.
type ClaimResult struct {
	Index       int      `json:"receipt_index"`
	ClaimDigest string   `json:"claim_digest"`
	Fingerprint string   `json:"replayed_fingerprint"`
	Differences []string `json:"differences"`
}

type Result struct {
	Schema           string        `json:"schema"`
	State            string        `json:"state"`
	Reason           string        `json:"reason"`
	ProfileID        string        `json:"profile_id,omitempty"`
	ManifestDigest   string        `json:"manifest_digest,omitempty"`
	FactsDigest      string        `json:"replayed_facts_digest,omitempty"`
	ComparedSnapshot bool          `json:"compared_snapshot,omitempty"`
	Differences      []string      `json:"differences,omitempty"`
	Claims           []ClaimResult `json:"claims,omitempty"`
}

func (r Result) ExitCode() int {
	switch r.State {
	case Reproduced, Packed:
		return 0
	case SignatureOnly, Different:
		return 2
	default:
		return 1
	}
}

func reject(reason string) Result {
	return Result{Schema: ResultSchema, State: Rejected, Reason: reason}
}
func partial(reason string) Result {
	return Result{Schema: ResultSchema, State: SignatureOnly, Reason: reason}
}
