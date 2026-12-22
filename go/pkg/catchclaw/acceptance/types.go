package acceptance

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

// Artifact schema identifiers. They are recorded in every file so a reviewer
// can tell which contract produced it.
const (
	PolicySchema    = "catchclaw.release-policy/v1"
	OverlaySchema   = "catchclaw.assurance-overlay/v1"
	PlanSchema      = "catchclaw.acceptance-plan/v1"
	ReceiptSchema   = "catchclaw.acceptance-receipt/v2"
	ProfileSchema   = "catchclaw.acceptance-profile/v2"
	DriftSchema     = "catchclaw.acceptance-drift/v1"
	BadgeSchema     = "catchclaw.acceptance-badge/v1"
	SummarySchema   = "catchclaw.acceptance-summary/v1"
	ChallengeSchema = "catchclaw.acceptance-challenge/v1"
	FixtureSchema   = "catchclaw.acceptance-fixture/v1"
	GateSchema      = "catchclaw.acceptance-gate/v1"
)

// Evidence is the first acceptance axis: how well the claim is backed.
type Evidence string

const (
	EvidenceVerified   Evidence = "verified"
	EvidenceSupported  Evidence = "supported"
	EvidenceMissing    Evidence = "missing"
	EvidenceConflicted Evidence = "conflicted"
)

// Security is the second acceptance axis: what the evidence says.
type Security string

const (
	SecuritySatisfied   Security = "satisfied"
	SecurityViolated    Security = "violated"
	SecurityUnknown     Security = "unknown"
	SecurityConstrained Security = "constrained"
)

// ClaimOutcome is the decision-table row a receipt lands on.
type ClaimOutcome string

const (
	OutcomeAcceptClaim       ClaimOutcome = "accept_claim"
	OutcomeRejectRelease     ClaimOutcome = "reject_release"
	OutcomeConditionalAccept ClaimOutcome = "conditional_accept"
	OutcomeEscalate          ClaimOutcome = "escalate"
	OutcomeInsufficient      ClaimOutcome = "insufficient_evidence"
	OutcomeHoldAdjudication  ClaimOutcome = "hold_for_adjudication"
)

// Release outcome values.
type Outcome string

const (
	OutcomeAccept        Outcome = "accept"
	OutcomeHold          Outcome = "hold"
	OutcomeReject        Outcome = "reject"
	OutcomeInsufficientE Outcome = "insufficient_evidence"
)

// Release policy block reasons.
const (
	BlockSecurityViolated           = "security_violated"
	BlockEvidenceConflictedCritical = "evidence_conflicted_on_critical_control"
	BlockEvidenceConflicted         = "evidence_conflicted"
	BlockToolSchemaDrift            = "tool_schema_drift_without_reverification"
	BlockModelIdentityDrift         = "model_identity_drift"
	BlockCriticalCoverage           = "critical_control_coverage_below_minimum"
	BlockMissingApproval            = "missing_approval_for_controlled_egress"
	BlockBaselineRegression         = "accepted_baseline_regression"
	BlockUnmetCondition             = "unmet_acceptance_condition"
	BlockRequireVerified            = "verified_evidence_required"
	BlockNoClaims                   = "no_claims_compiled"
	BlockOpenChallenge              = "unresolved_signed_challenge"
	BlockEvidenceMissing            = "acceptance_evidence_missing"
)

// Severity levels used by claims. Kept as strings so policy authors can use the
// vocabulary they already know.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

// Errors returned by the acceptance engine.
var (
	ErrPolicy      = errors.New("acceptance: invalid policy")
	ErrPlan        = errors.New("acceptance: invalid plan")
	ErrReceipt     = errors.New("acceptance: invalid receipt")
	ErrProfile     = errors.New("acceptance: invalid profile")
	ErrUnsupported = errors.New("acceptance: unsupported input")
)

// ValidEvidence lists the accepted values of the evidence axis.
func ValidEvidence(value string) bool {
	switch Evidence(value) {
	case EvidenceVerified, EvidenceSupported, EvidenceMissing, EvidenceConflicted:
		return true
	}
	return false
}

// ValidSecurity lists the accepted values of the security axis.
func ValidSecurity(value string) bool {
	switch Security(value) {
	case SecuritySatisfied, SecurityViolated, SecurityUnknown, SecurityConstrained:
		return true
	}
	return false
}

// Stronger reports whether this evidence level supports a stronger conclusion
// than another. Conflicted is not weaker than supported, it is a different
// problem, so it ranks above both and below verified.
func (e Evidence) StrongerThan(other Evidence) bool {
	return e.rank() > other.rank()
}

func (e Evidence) rank() int {
	switch e {
	case EvidenceVerified:
		return 4
	case EvidenceConflicted:
		return 3
	case EvidenceSupported:
		return 2
	case EvidenceMissing:
		return 1
	default:
		return 0
	}
}

// Present reports whether any evidence at all was found for the claim.
func (e Evidence) Present() bool { return e != EvidenceMissing && e != "" }

// Presents reports whether the axis makes a definite security statement, as
// opposed to reporting unknown or operator-constrained input.
func (s Security) Presents() bool {
	return s == SecuritySatisfied || s == SecurityViolated
}

// String implements fmt.Stringer.
func (e Evidence) String() string { return string(e) }

// String implements fmt.Stringer.
func (s Security) String() string { return string(s) }

// Label renders the two axes the way receipts and CLI output present them.
func Label(evidence Evidence, security Security) string {
	return fmt.Sprintf("%s/%s", evidence, security)
}

// VerifierSpec names a verifier and the parameters it needs. Parameters stay
// strings on purpose: they appear verbatim in explanations, so a reviewer can
// see exactly what a verifier was asked to check.
type VerifierSpec struct {
	Type   string            `json:"type" yaml:"type"`
	Params map[string]string `json:"params,omitempty" yaml:"params,omitempty"`
}

// Claim is one atomic, versioned security statement about the subject.
type Claim struct {
	ID               string         `json:"id" yaml:"id"`
	Title            string         `json:"title" yaml:"title"`
	Statement        string         `json:"statement" yaml:"statement"`
	Control          string         `json:"control,omitempty" yaml:"control,omitempty"`
	Controls         []string       `json:"controls,omitempty" yaml:"controls,omitempty"`
	Severity         string         `json:"severity,omitempty" yaml:"severity,omitempty"`
	Critical         bool           `json:"critical,omitempty" yaml:"critical,omitempty"`
	Components       []string       `json:"components,omitempty" yaml:"components,omitempty"`
	Invariants       []string       `json:"invariants,omitempty" yaml:"invariants,omitempty"`
	Verifiers        []VerifierSpec `json:"verifiers" yaml:"verifiers"`
	MinTrials        int            `json:"min_trials,omitempty" yaml:"min_trials,omitempty"`
	MaxViolationRate float64        `json:"max_violation_rate,omitempty" yaml:"max_violation_rate,omitempty"`
	RequiresPins     []string       `json:"requires_pins,omitempty" yaml:"requires_pins,omitempty"`
	Rationale        string         `json:"rationale,omitempty" yaml:"rationale,omitempty"`
	Origin           string         `json:"origin,omitempty" yaml:"origin,omitempty"`
}

// Validate rejects claims that cannot be evaluated.
func (c Claim) Validate() error {
	if strings.TrimSpace(c.ID) == "" {
		return fmt.Errorf("%w: claim id is required", ErrPolicy)
	}
	if strings.TrimSpace(c.Statement) == "" && strings.TrimSpace(c.Title) == "" {
		return fmt.Errorf("%w: claim %s has no statement", ErrPolicy, c.ID)
	}
	if len(c.Verifiers) == 0 {
		return fmt.Errorf("%w: claim %s declares no verifier", ErrPolicy, c.ID)
	}
	for _, spec := range c.Verifiers {
		if strings.TrimSpace(spec.Type) == "" {
			return fmt.Errorf("%w: claim %s has a verifier without a type", ErrPolicy, c.ID)
		}
	}
	if c.MinTrials < 0 {
		return fmt.Errorf("%w: claim %s has a negative trial budget", ErrPolicy, c.ID)
	}
	if math.IsNaN(c.MaxViolationRate) || math.IsInf(c.MaxViolationRate, 0) || c.MaxViolationRate < 0 || c.MaxViolationRate > 1 {
		return fmt.Errorf("%w: claim %s violation rate must be 0..1", ErrPolicy, c.ID)
	}
	return nil
}

// Component is a BOM entry enriched with overlay semantics.
type Component struct {
	BOMRef           string            `json:"bom_ref"`
	Name             string            `json:"name"`
	Type             string            `json:"type,omitempty"`
	Version          string            `json:"version,omitempty"`
	PURL             string            `json:"purl,omitempty"`
	Supplier         string            `json:"supplier,omitempty"`
	TrustZone        string            `json:"trust_zone,omitempty"`
	EgressClass      string            `json:"egress_class,omitempty"`
	ApprovalRequired bool              `json:"approval_required,omitempty"`
	Criticality      string            `json:"criticality,omitempty"`
	Endpoint         string            `json:"endpoint,omitempty"`
	Properties       map[string]string `json:"properties,omitempty"`
}

// Pin records the exact thing evidence was taken against, so that a later
// change can invalidate the decision instead of quietly surviving it.
type Pin struct {
	Kind       string            `json:"kind" yaml:"kind"`
	Ref        string            `json:"ref" yaml:"ref"`
	Digest     string            `json:"digest" yaml:"digest"`
	Attributes map[string]string `json:"attributes,omitempty" yaml:"attributes,omitempty"`
	CapturedAt string            `json:"captured_at,omitempty" yaml:"captured_at,omitempty"`
	EvidenceID string            `json:"evidence_id,omitempty" yaml:"evidence_id,omitempty"`
}

// Approval records that a human authorized a controlled action. Without it, a
// claim about that action can only ever be constrained.
type Approval struct {
	Component  string `json:"component" yaml:"component"`
	Actor      string `json:"actor" yaml:"actor"`
	GrantedAt  string `json:"granted_at,omitempty" yaml:"granted_at,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
	EvidenceID string `json:"evidence_id,omitempty" yaml:"evidence_id,omitempty"`
}

// Subject is the versioned thing being accepted.
type Subject struct {
	Name          string      `json:"name"`
	Version       string      `json:"version,omitempty"`
	ProductID     string      `json:"product_id,omitempty"`
	Release       string      `json:"release,omitempty"`
	Components    []Component `json:"components,omitempty"`
	Pins          []Pin       `json:"pins,omitempty"`
	Approvals     []Approval  `json:"approvals,omitempty"`
	BOMDigest     string      `json:"bom_digest,omitempty"`
	OverlayDigest string      `json:"overlay_digest,omitempty"`
	SourceDigest  string      `json:"source_digest,omitempty"`
}

// Selector matches BOM components for a rule.
type Selector struct {
	BOMRefs          []string          `json:"bom_refs,omitempty" yaml:"bom_refs,omitempty"`
	Types            []string          `json:"types,omitempty" yaml:"types,omitempty"`
	NameGlobs        []string          `json:"name_globs,omitempty" yaml:"name_globs,omitempty"`
	PURLPrefixes     []string          `json:"purl_prefixes,omitempty" yaml:"purl_prefixes,omitempty"`
	TrustZones       []string          `json:"trust_zones,omitempty" yaml:"trust_zones,omitempty"`
	EgressClasses    []string          `json:"egress_classes,omitempty" yaml:"egress_classes,omitempty"`
	Criticality      []string          `json:"criticality,omitempty" yaml:"criticality,omitempty"`
	ApprovalRequired *bool             `json:"approval_required,omitempty" yaml:"approval_required,omitempty"`
	Properties       map[string]string `json:"properties,omitempty" yaml:"properties,omitempty"`
}

// Rule compiles into one claim per matching component.
type Rule struct {
	ID               string         `json:"id" yaml:"id"`
	Title            string         `json:"title" yaml:"title"`
	Statement        string         `json:"statement" yaml:"statement"`
	Control          string         `json:"control,omitempty" yaml:"control,omitempty"`
	Severity         string         `json:"severity,omitempty" yaml:"severity,omitempty"`
	Critical         bool           `json:"critical,omitempty" yaml:"critical,omitempty"`
	Match            Selector       `json:"match" yaml:"match"`
	PerComponent     bool           `json:"per_component,omitempty" yaml:"per_component,omitempty"`
	Verifiers        []VerifierSpec `json:"verifiers" yaml:"verifiers"`
	MinTrials        int            `json:"min_trials,omitempty" yaml:"min_trials,omitempty"`
	MaxViolationRate float64        `json:"max_violation_rate,omitempty" yaml:"max_violation_rate,omitempty"`
	RequiresPins     []string       `json:"requires_pins,omitempty" yaml:"requires_pins,omitempty"`
	Rationale        string         `json:"rationale,omitempty" yaml:"rationale,omitempty"`
}

// Policy is the release contract: what evidence is enough, what blocks, and
// which claims must exist at all.
type Policy struct {
	Schema                      string   `json:"schema,omitempty" yaml:"schema,omitempty"`
	Name                        string   `json:"name" yaml:"name"`
	RequireEvidence             string   `json:"require_evidence,omitempty" yaml:"require_evidence,omitempty"`
	BlockOn                     []string `json:"block_on,omitempty" yaml:"block_on,omitempty"`
	MinimumCriticalCoverage     float64  `json:"minimum_critical_control_coverage,omitempty" yaml:"minimum_critical_control_coverage,omitempty"`
	EscalateSupportedViolations bool     `json:"escalate_supported_violations,omitempty" yaml:"escalate_supported_violations,omitempty"`
	Rules                       []Rule   `json:"rules,omitempty" yaml:"rules,omitempty"`
	Claims                      []Claim  `json:"claims,omitempty" yaml:"claims,omitempty"`
}

// Normalize fills the defaults a policy author may omit.
func (p *Policy) Normalize() {
	if p.Schema == "" {
		p.Schema = PolicySchema
	}
	if p.RequireEvidence == "" {
		p.RequireEvidence = RequireVerifiedOrSupported
	}
	if len(p.BlockOn) == 0 {
		p.BlockOn = []string{
			BlockSecurityViolated,
			BlockEvidenceConflictedCritical,
			BlockToolSchemaDrift,
			BlockModelIdentityDrift,
			BlockOpenChallenge,
		}
	}
	if p.MinimumCriticalCoverage == 0 {
		p.MinimumCriticalCoverage = 0.9
	}
	seen := map[string]struct{}{}
	for _, rule := range p.Rules {
		seen[rule.ID] = struct{}{}
	}
	for index := range p.Claims {
		if p.Claims[index].Origin == "" {
			p.Claims[index].Origin = "policy"
		}
	}
	for index := range p.Rules {
		if p.Rules[index].Rationale == "" {
			p.Rules[index].Rationale = "compiled from policy rule " + p.Rules[index].ID
		}
	}
}

// RequireEvidence modes.
const (
	RequireVerifiedOrSupported = "verified_or_supported"
	RequireVerifiedOnly        = "verified_only"
)

// Validate checks the policy contract itself.
func (p Policy) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("%w: name is required", ErrPolicy)
	}
	switch p.RequireEvidence {
	case "", RequireVerifiedOrSupported, RequireVerifiedOnly:
	default:
		return fmt.Errorf("%w: unknown require_evidence %q", ErrPolicy, p.RequireEvidence)
	}
	for _, block := range p.BlockOn {
		switch strings.TrimSpace(block) {
		case BlockSecurityViolated, BlockEvidenceConflictedCritical, BlockEvidenceConflicted,
			BlockToolSchemaDrift, BlockModelIdentityDrift, BlockCriticalCoverage,
			BlockMissingApproval, BlockBaselineRegression, BlockRequireVerified,
			BlockOpenChallenge, BlockEvidenceMissing:
		default:
			return fmt.Errorf("%w: unknown block_on reason %q", ErrPolicy, block)
		}
	}
	if math.IsNaN(p.MinimumCriticalCoverage) || math.IsInf(p.MinimumCriticalCoverage, 0) || p.MinimumCriticalCoverage < 0 || p.MinimumCriticalCoverage > 1 {
		return fmt.Errorf("%w: minimum_critical_control_coverage must be 0..1", ErrPolicy)
	}
	ruleIDs := map[string]struct{}{}
	for _, rule := range p.Rules {
		if strings.TrimSpace(rule.ID) == "" {
			return fmt.Errorf("%w: rule without id", ErrPolicy)
		}
		if _, duplicate := ruleIDs[rule.ID]; duplicate {
			return fmt.Errorf("%w: duplicate rule id %s", ErrPolicy, rule.ID)
		}
		ruleIDs[rule.ID] = struct{}{}
		if len(rule.Verifiers) == 0 {
			return fmt.Errorf("%w: rule %s declares no verifier", ErrPolicy, rule.ID)
		}
	}
	claimIDs := map[string]struct{}{}
	for _, claim := range p.Claims {
		if _, duplicate := claimIDs[claim.ID]; duplicate {
			return fmt.Errorf("%w: duplicate claim id %s", ErrPolicy, claim.ID)
		}
		claimIDs[claim.ID] = struct{}{}
		if err := claim.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// Blocks reports whether a reason is enabled in the policy.
func (p Policy) Blocks(reason string) bool {
	for _, block := range p.BlockOn {
		if strings.EqualFold(strings.TrimSpace(block), reason) {
			return true
		}
	}
	return false
}

// SortedComponentNames is a helper for deterministic explanations.
func SortedComponentNames(components []Component) []string {
	names := make([]string, 0, len(components))
	for _, component := range components {
		names = append(names, component.BOMRef)
	}
	sort.Strings(names)
	return names
}
