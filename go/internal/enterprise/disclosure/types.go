// Package disclosure makes local, synthetic review copies of an already
// signed profile archive. Permission and recipient inputs belong to the
// operator. No value in the source archive can authorize disclosure.
package disclosure

import (
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	ScopeSchema     = "catchclaw.review-copy-scope/v1"
	OriginSchema    = "catchclaw.review-copy-origin/v1"
	RecipientSchema = "catchclaw.review-recipient/v1"
	GrantSchema     = "catchclaw.review-copy-grant/v1"
	ResultSchema    = "catchclaw.review-copy-result/v1"
	summarySchema   = "catchclaw.review-copy-summary/v1"
	Original        = "original"
	Summary         = "summary"
	purpose         = "offline_profile_review"
)

type Scope struct {
	Schema     string    `json:"schema"`
	Mode       string    `json:"mode"`
	Tenant     string    `json:"tenant"`
	Region     string    `json:"source_region"`
	Purpose    string    `json:"purpose"`
	Level      string    `json:"level"`
	Manifest   string    `json:"manifest_digest"`
	Policy     string    `json:"source_policy_digest"`
	Recipient  string    `json:"recipient_digest"`
	Fields     []string  `json:"fields"`
	ValidFrom  time.Time `json:"valid_from"`
	ValidUntil time.Time `json:"valid_until"`
}

type Recipient struct {
	Schema  string `json:"schema"`
	ID      string `json:"recipient_id"`
	Tenant  string `json:"tenant"`
	Region  string `json:"region"`
	Purpose string `json:"purpose"`
	Level   string `json:"level"`
}

// Origin is the operator's independent placement record. The legacy
// signed profile does not state the tenant or region where it is held.
type Origin struct {
	Schema   string `json:"schema"`
	Tenant   string `json:"tenant"`
	Region   string `json:"region"`
	Purpose  string `json:"purpose"`
	Manifest string `json:"manifest_digest"`
	Policy   string `json:"source_policy_digest"`
}

// The expected digest is not included in Scope. An authorized operator
// can calculate the exact candidate before anyone approves a transfer.
type Grant struct {
	Schema    string    `json:"schema"`
	Status    string    `json:"status"`
	Scope     Scope     `json:"scope"`
	Expected  string    `json:"expected_digest"`
	RevokedAt time.Time `json:"revoked_at,omitzero"`
}

type Request struct {
	Dir, Operator, Origin, Scope, Grant, Recipient, Out string
	Now                                                 time.Time
}

// Result has no producer-controlled strings, identities or paths.
type Result struct {
	Schema string `json:"schema"`
	State  string `json:"state"`
	Reason string `json:"reason"`
	Digest string `json:"copy_digest,omitempty"`
}

func (r Result) ExitCode() int {
	switch r.State {
	case "prepared", "created", "reproduced":
		return 0
	case "delivery_only", "different":
		return 2
	default:
		return 1
	}
}

func denied(reason string) Result {
	return Result{Schema: ResultSchema, State: "rejected", Reason: reason}
}

func label(s string) bool {
	if len(s) == 0 || len(s) > 96 || s == "unknown" || s == "all" {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789._-", c) {
			return false
		}
	}
	return !strings.ContainsRune("._-", rune(s[0]))
}

func fields(level string) []string {
	if level == Original {
		return []string{"manifest.json", "profile.json", "evidence.json", "semantics.json"}
	}
	return []string{"archive_reference", "source_difference", "receipts", "replay_limits"}
}

func (s Scope) permittedFields() bool {
	allowed := fields(s.Level)
	// A declared snapshot may never be stripped. original also checks
	// the exact set against the independently pinned source manifest.
	return slices.Equal(s.Fields, allowed) || s.Level == Original && slices.Equal(s.Fields, allowed[:3])
}

func (s Scope) validate(now time.Time, r Recipient) string {
	if s.Schema != ScopeSchema || s.Mode != "synthetic" || !label(s.Tenant) || !label(s.Region) || s.Purpose != purpose ||
		(s.Level != Original && s.Level != Summary) || !s.permittedFields() ||
		!evidence.IsHash(s.Manifest) || !evidence.IsHash(s.Policy) || !evidence.IsHash(s.Recipient) ||
		now.IsZero() || s.ValidFrom.IsZero() || !s.ValidFrom.Before(s.ValidUntil) {
		return "invalid_scope"
	}
	if now.Before(s.ValidFrom) {
		return "inactive"
	}
	if !now.Before(s.ValidUntil) {
		return "expired"
	}
	digest, err := evidence.HashValue(r)
	if err != nil || r.Schema != RecipientSchema || !label(r.ID) || !label(r.Region) || r.Tenant != s.Tenant ||
		r.Purpose != s.Purpose || r.Level != s.Level || digest != s.Recipient {
		return "wrong_recipient"
	}
	if s.Level == Original && r.Region != s.Region {
		return "region_denied"
	}
	return ""
}
