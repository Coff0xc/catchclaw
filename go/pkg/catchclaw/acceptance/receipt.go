package acceptance

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Verdict is one verifier's answer about one claim. A claim may be examined by
// several verifiers; the receipt merges their verdicts without ever averaging
// them away.
type Verdict struct {
	Verifier    string      `json:"verifier"`
	Evidence    Evidence    `json:"evidence"`
	Security    Security    `json:"security"`
	Detail      string      `json:"detail,omitempty"`
	EvidenceIDs []string    `json:"evidence_ids,omitempty"`
	Gaps        []string    `json:"gaps,omitempty"`
	Conditions  []string    `json:"conditions,omitempty"`
	Trials      *TrialStats `json:"trials,omitempty"`
}

// Conflict records that evidence disagrees. Conflicts are never silently
// resolved: they hold the claim for adjudication and name both sides.
type Conflict struct {
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
	Left   string `json:"left,omitempty"`
	Right  string `json:"right,omitempty"`
}

// IntegrityCounts summarizes how much of the relied-upon payload material could
// be recomputed on this machine.
type IntegrityCounts struct {
	Verified     int `json:"verified"`
	Mismatch     int `json:"mismatch"`
	Absent       int `json:"absent"`
	Unverifiable int `json:"unverifiable"`
}

// StratumSummary is a per-configuration slice of a statistical result. Separate
// strata are reported separately: pooling across models or sampling settings
// would turn 100 dependent runs into a fake sample of 100.
type StratumSummary struct {
	Name       string  `json:"name"`
	Total      int     `json:"total"`
	Violations int     `json:"violations"`
	Rate       float64 `json:"rate"`
	Upper95    float64 `json:"upper95"`
}

// TrialStats is the honest statistical view of repeated evidence.
type TrialStats struct {
	Total             int              `json:"total"`
	Violations        int              `json:"violations"`
	Errors            int              `json:"errors"`
	Constrained       int              `json:"constrained"`
	Clusters          int              `json:"clusters"`
	IndependenceClass string           `json:"independence_class,omitempty"`
	Rate              float64          `json:"rate"`
	UpperBound        float64          `json:"upper_bound"`
	Required          int              `json:"required,omitempty"`
	Sufficient        bool             `json:"sufficient"`
	Pooling           string           `json:"pooling,omitempty"`
	Strata            []StratumSummary `json:"strata,omitempty"`
}

// Receipt is the evidence-bound, hashable answer for a single claim.
type Receipt struct {
	Schema       string          `json:"schema"`
	ClaimID      string          `json:"claim_id"`
	Evidence     Evidence        `json:"evidence"`
	Security     Security        `json:"security"`
	Outcome      ClaimOutcome    `json:"outcome"`
	Verdicts     []Verdict       `json:"verdicts,omitempty"`
	EvidenceIDs  []string        `json:"evidence_ids,omitempty"`
	Missing      []string        `json:"missing,omitempty"`
	Gaps         []string        `json:"gaps,omitempty"`
	Conflicts    []Conflict      `json:"conflicts,omitempty"`
	Integrity    IntegrityCounts `json:"integrity"`
	Conditions   []string        `json:"conditions,omitempty"`
	FollowUps    []string        `json:"follow_ups,omitempty"`
	Explain      []string        `json:"explain"`
	Pins         []Pin           `json:"pins,omitempty"`
	Trials       *TrialStats     `json:"trials,omitempty"`
	BundleDigest string          `json:"bundle_digest,omitempty"`
	ReceiptHash  string          `json:"receipt_hash,omitempty"`
	EvaluatedAt  string          `json:"evaluated_at"`
}

// Summary is the one-line form used in CLI tables.
func (r Receipt) Summary() string {
	return r.ClaimID + " " + Label(r.Evidence, r.Security) + " -> " + string(r.Outcome)
}

// Options tunes evaluation for a whole run.
type Options struct {
	Now              time.Time
	TrialBudget      int
	Seed             string
	AllowProducer    bool
	EnforceIntegrity bool
}

// Clock returns the timestamp to record.
func (o Options) Clock() string {
	if o.Now.IsZero() {
		return evidence.Now()
	}
	return o.Now.UTC().Format(time.RFC3339)
}

// Request is everything a verifier may look at.
type Request struct {
	Claim   Claim
	Bundle  *evidence.Bundle
	Subject Subject
	Options Options
}

// Items returns the bundle items a verifier is allowed to reason about,
// narrowed to the claim's components when the claim names any.
func (r Request) Items() []evidence.Item {
	if r.Bundle == nil {
		return nil
	}
	items := r.Bundle.Items
	if len(r.Claim.Components) == 0 {
		return items
	}
	var matched []evidence.Item
	for _, item := range items {
		if item.Component == "" {
			matched = append(matched, item)
			continue
		}
		for _, component := range r.Claim.Components {
			if strings.EqualFold(item.Component, component) {
				matched = append(matched, item)
				break
			}
		}
	}
	return matched
}

// Param reads a verifier parameter with a fallback.
func (r Request) Param(key, fallback string) string {
	for _, spec := range r.Claim.Verifiers {
		if spec.Params == nil {
			continue
		}
		if value, ok := spec.Params[key]; ok && strings.TrimSpace(value) != "" {
			return value
		}
	}
	return fallback
}

// Verifier turns evidence into a verdict for one claim.
type Verifier interface {
	Type() string
	Verify(ctx context.Context, req Request) (Verdict, error)
}

// Factory builds a configured verifier for a claim.
type Factory func(spec VerifierSpec) (Verifier, error)

// Registry holds the verifier implementations an acceptance run may use.
type Registry struct {
	mu        sync.RWMutex
	factories map[string]Factory
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{factories: map[string]Factory{}}
}

// Register adds a factory under a verifier type name.
func (r *Registry) Register(name string, factory Factory) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.factories == nil {
		r.factories = map[string]Factory{}
	}
	r.factories[name] = factory
}

// RegisterVerifier adapts a stateless verifier as a factory.
func (r *Registry) RegisterVerifier(v Verifier) {
	r.Register(v.Type(), func(VerifierSpec) (Verifier, error) { return v, nil })
}

// Build resolves a verifier spec.
func (r *Registry) Build(spec VerifierSpec) (Verifier, error) {
	r.mu.RLock()
	factory, ok := r.factories[strings.ToLower(strings.TrimSpace(spec.Type))]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: unknown verifier type %q", ErrUnsupported, spec.Type)
	}
	verifier, err := factory(spec)
	if err != nil {
		return nil, err
	}
	if verifier == nil {
		return nil, fmt.Errorf("%w: verifier %q returned nothing", ErrUnsupported, spec.Type)
	}
	return verifier, nil
}

// Types lists registered verifier names in stable order.
func (r *Registry) Types() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.factories))
	for name := range r.factories {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Supports reports whether a verifier type is available.
func (r *Registry) Supports(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.factories[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

func uniqueSorted(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if _, duplicate := seen[trimmed]; duplicate {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}
