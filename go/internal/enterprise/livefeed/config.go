// Package livefeed accepts bounded, explicitly registered evidence exports.
// It provides a producer handler and an in-process read view, never a listener.
package livefeed

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const MaxSources = 128

type Config struct {
	Policy ingest.Policy `json:"policy"`
	Grants []Grant       `json:"grants"`
}

// Grant is operator input. An export can neither renew the window nor choose
// a new registration. A source sequence continues across grant changes.
type Grant struct {
	SourceID    string    `json:"source_id"`
	Generation  uint64    `json:"generation"`
	TokenSHA256 string    `json:"token_sha256"`
	NotBefore   time.Time `json:"not_before"`
	ExpiresAt   time.Time `json:"expires_at"`
	Revoked     bool      `json:"revoked,omitempty"`
}

type reason string

func (r reason) Error() string { return string(r) }

const (
	errConfig      reason = "invalid_registration"
	errBinding     reason = "registration_mismatch"
	errStale       reason = "stale_grant"
	errChanged     reason = "grant_conflict"
	errReuse       reason = "credential_reused"
	errCredentials reason = "invalid_credentials"
	errRevoked     reason = "grant_revoked"
	errEarly       reason = "grant_not_started"
	errExpired     reason = "grant_expired"
	errClock       reason = "receiver_clock_regressed"
	errStorage     reason = "store_unavailable"
	errCorrupt     reason = "inconsistent_store"
	errSequence    reason = "sequence_conflict"
	errBatch       reason = "batch_conflict"
	errEvent       reason = "observation_conflict"
	errGap         reason = "sequence_gap"
	errLimit       reason = "invalid_limit"
)

type registration struct {
	policy    ingest.Policy
	binding   string
	producers map[string]producer
}

type producer struct {
	grant   Grant
	route   ingest.Route
	token   [sha256.Size]byte
	binding string
}

type proof struct {
	source     string
	generation uint64
	token      [sha256.Size]byte
}

func (r registration) authorize(p proof, now time.Time) (producer, error) {
	src, ok := r.producers[p.source]
	if !ok || subtle.ConstantTimeCompare(src.token[:], p.token[:]) != 1 {
		return producer{}, errCredentials
	}
	switch {
	case src.grant.Generation != p.generation:
		return producer{}, errStale
	case src.grant.Revoked:
		return producer{}, errRevoked
	case now.Before(src.grant.NotBefore):
		return producer{}, errEarly
	case !now.Before(src.grant.ExpiresAt):
		return producer{}, errExpired
	}
	return src, nil
}

func register(c Config) (registration, error) {
	if len(c.Policy.Sources) == 0 || len(c.Policy.Sources) > MaxSources || len(c.Grants) != len(c.Policy.Sources) {
		return registration{}, errConfig
	}
	// Reuse the regular policy checks and take a private copy. No export is
	// written to OutputDir. The operator alone selects the database path.
	if c.Policy.OutputDir == "" {
		c.Policy.OutputDir = "."
	}
	raw, err := json.Marshal(c.Policy)
	if err != nil {
		return registration{}, errConfig
	}
	policy, err := ingest.ParsePolicy(raw)
	if err != nil {
		return registration{}, errConfig
	}
	slices.SortFunc(policy.Sources, func(a, b ingest.Source) int { return strings.Compare(a.ID, b.ID) })
	binding, err := evidence.HashValue(policy)
	if err != nil {
		return registration{}, errConfig
	}
	r := registration{policy: policy, binding: binding, producers: make(map[string]producer)}
	used := make(map[[sha256.Size]byte]bool)
	for _, g := range c.Grants {
		route, err := policy.AuthorizeRuntime(g.SourceID, policy.Region)
		if err != nil || g.Generation == 0 || g.NotBefore.IsZero() || !g.ExpiresAt.After(g.NotBefore) ||
			len(g.TokenSHA256) != 2*sha256.Size || strings.ToLower(g.TokenSHA256) != g.TokenSHA256 {
			return registration{}, errConfig
		}
		if _, exists := r.producers[g.SourceID]; exists {
			return registration{}, errConfig
		}
		g.NotBefore, g.ExpiresAt = g.NotBefore.UTC(), g.ExpiresAt.UTC()
		raw, err := json.Marshal(g)
		if err != nil {
			return registration{}, errConfig
		}
		src := producer{grant: g, route: route, binding: evidence.HashBytes(raw)}
		if _, err := hex.Decode(src.token[:], []byte(g.TokenSHA256)); err != nil || used[src.token] || src.token == [sha256.Size]byte{} {
			return registration{}, errConfig
		}
		used[src.token] = true
		r.producers[g.SourceID] = src
	}
	return r, nil
}
