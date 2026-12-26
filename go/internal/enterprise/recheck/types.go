// Package recheck reuses receiver-signed native acceptance profiles from
// bounded synthetic exercises. It never takes a verdict from a delivery.
package recheck

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	InputSchema    = "catchclaw.receipt-recheck-input/v1"
	ReceiverSchema = "catchclaw.receipt-recheck-receiver/v1"
	ReportSchema   = "catchclaw.receipt-recheck/v1"
	cacheSchema    = "catchclaw.receipt-recheck-cache/v1"
	synthetic      = "synthetic"
	maxRows        = 32
	maxSources     = 16
	maxItems       = 128
)

// Receiver belongs to the operator, separately from the request and cache.
// At evaluates evidence while Now checks continued permission and freshness.
type Receiver struct {
	Schema     string            `json:"schema"`
	Mode       string            `json:"mode"`
	Scope      catalog.Scope     `json:"scope"`
	At         time.Time         `json:"at"`
	Now        time.Time         `json:"now"`
	TTLSeconds int               `json:"ttl_seconds"`
	Policy     acceptance.Policy `json:"policy"`
	Verifier   acceptance.Tool   `json:"verifier"`
	Bindings   []Binding         `json:"bindings"`
	SignerID   string            `json:"signer_id"`
	Trust      []Anchor          `json:"trust"`
}

type Binding struct {
	ID      string             `json:"binding_id"`
	Subject acceptance.Subject `json:"subject"`
	Sources []Grant            `json:"sources"`
}

type Grant struct {
	SourceID      string         `json:"source_id"`
	GrantRef      string         `json:"grant_ref"`
	AuthorityRef  string         `json:"authority_ref"`
	Producer      string         `json:"producer"`
	Component     string         `json:"component"`
	Window        catalog.Window `json:"window"`
	MaxAgeSeconds int            `json:"max_age_seconds"`
	// Local evidence is permitted only for independently pinned whole bundles.
	LocalBundles []string `json:"local_bundle_digests,omitempty"`
}

type Anchor struct {
	PublicPEM string         `json:"public_pem"`
	Window    catalog.Window `json:"window"`
}

type Input struct {
	Schema   string    `json:"schema"`
	Mode     string    `json:"mode"`
	Requests []Request `json:"requests"`
}

type Request struct {
	Scope     catalog.Scope   `json:"scope"`
	BindingID string          `json:"binding_id"`
	Subject   string          `json:"subject"`
	Sources   []Source        `json:"sources"`
	Bundle    evidence.Bundle `json:"bundle"`
}

type Source struct {
	SourceID     string `json:"source_id"`
	AuthorityRef string `json:"authority_ref"`
	GrantRef     string `json:"grant_ref"`
	Revision     string `json:"revision"`
}

type Report struct {
	Schema          string        `json:"schema"`
	Mode            string        `json:"mode"`
	Scope           catalog.Scope `json:"scope"`
	At              time.Time     `json:"at"`
	Now             time.Time     `json:"now"`
	Hits            int           `json:"hits"`
	Misses          int           `json:"misses"`
	Denied          int           `json:"denied"`
	VerifierCalls   int           `json:"verifier_calls"`
	ComparisonCalls int           `json:"comparison_calls"`
	Results         []Result      `json:"results"`
}

type Result struct {
	BindingID       string              `json:"binding_id"`
	Status          string              `json:"status"`
	Reasons         []string            `json:"reasons"`
	VerifierCalls   int                 `json:"verifier_calls"`
	ComparisonCalls int                 `json:"comparison_calls"`
	FullMatch       *bool               `json:"full_match,omitempty"`
	Profile         *acceptance.Profile `json:"profile,omitempty"`
}

// Every dependency is separately comparable to explain why a row missed.
type pins struct {
	Scope      catalog.Scope   `json:"scope"`
	BindingID  string          `json:"binding_id"`
	Subject    string          `json:"subject_digest"`
	Evidence   string          `json:"evidence_digest"`
	Eligible   string          `json:"eligible_digest"`
	Sources    string          `json:"sources_digest"`
	Grants     string          `json:"grants_digest"`
	Policy     string          `json:"policy_digest"`
	Plan       string          `json:"plan_id"`
	At         time.Time       `json:"at"`
	Verifier   acceptance.Tool `json:"verifier"`
	Engine     string          `json:"engine"`
	Trust      string          `json:"trust_digest"`
	TTLSeconds int             `json:"ttl_seconds"`
}

type candidate struct {
	plan   *acceptance.Plan
	bundle evidence.Bundle
	pins   pins
	stale  bool
}
