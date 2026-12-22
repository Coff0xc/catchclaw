package acceptance

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Plan is the compiled set of claims a subject must satisfy, plus the policy and
// inventory it was compiled from. It is the handoff between "what we have" and
// "what we are willing to accept".
type Plan struct {
	Schema      string        `json:"schema"`
	PlanID      string        `json:"plan_id"`
	GeneratedAt string        `json:"generated_at"`
	Subject     Subject       `json:"subject"`
	Policy      Policy        `json:"policy"`
	Claims      []Claim       `json:"claims"`
	Skipped     []SkippedRule `json:"skipped_rules,omitempty"`
	TrialBudget int           `json:"trial_budget,omitempty"`
	Seed        string        `json:"seed,omitempty"`
	Notes       string        `json:"notes,omitempty"`
}

// SkippedRule records that a policy rule compiled to nothing, so a control that
// never entered scope stays visible instead of disappearing.
type SkippedRule struct {
	RuleID string `json:"rule_id"`
	Reason string `json:"reason"`
}

// Compile turns inventory, overlay and policy into testable claims.
func Compile(subject Subject, policy Policy) (*Plan, error) {
	policy.Normalize()
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(subject.Name) == "" {
		return nil, fmt.Errorf("%w: subject name is required", ErrPlan)
	}
	claims := make([]Claim, 0, len(policy.Claims)+len(policy.Rules))
	var skipped []SkippedRule

	for _, claim := range policy.Claims {
		claim.Origin = firstOr([]string{claim.Origin}, "policy")
		claim = withDefaults(claim)
		if err := claim.Validate(); err != nil {
			return nil, err
		}
		claims = append(claims, claim)
	}

	for _, rule := range policy.Rules {
		matched := selectComponents(subject.Components, rule.Match)
		if len(matched) == 0 {
			skipped = append(skipped, SkippedRule{
				RuleID: rule.ID,
				Reason: "no component in the inventory matches the rule selector",
			})
			continue
		}
		if rule.PerComponent {
			for _, component := range matched {
				claims = append(claims, compileRule(rule, []Component{component}))
			}
		} else {
			claims = append(claims, compileRule(rule, matched))
		}
	}

	sort.SliceStable(claims, func(i, j int) bool { return claims[i].ID < claims[j].ID })
	if err := rejectDuplicates(claims); err != nil {
		return nil, err
	}
	for _, claim := range claims {
		if err := claim.Validate(); err != nil {
			return nil, err
		}
	}

	plan := &Plan{
		Schema:      PlanSchema,
		GeneratedAt: evidence.Now(),
		Subject:     subject,
		Policy:      policy,
		Claims:      claims,
		Skipped:     skipped,
	}
	id, err := plan.digest()
	if err != nil {
		return nil, err
	}
	plan.PlanID = id
	return plan, nil
}

func withDefaults(claim Claim) Claim {
	if claim.Severity == "" {
		if claim.Critical {
			claim.Severity = SeverityCritical
		} else {
			claim.Severity = SeverityMedium
		}
	}
	if claim.Title == "" {
		claim.Title = claim.ID
	}
	if claim.Statement == "" {
		claim.Statement = claim.Title
	}
	claim.Components = uniqueSorted(claim.Components)
	claim.Controls = uniqueSorted(claimControls(claim))
	return claim
}

func compileRule(rule Rule, components []Component) Claim {
	refs := make([]string, 0, len(components))
	for _, component := range components {
		refs = append(refs, component.BOMRef)
	}
	claim := Claim{
		ID:               rule.ID,
		Title:            rule.Title,
		Statement:        rule.Statement,
		Control:          rule.Control,
		Controls:         []string{rule.Control},
		Severity:         rule.Severity,
		Critical:         rule.Critical,
		Components:       uniqueSorted(refs),
		Verifiers:        rule.Verifiers,
		MinTrials:        rule.MinTrials,
		MaxViolationRate: rule.MaxViolationRate,
		RequiresPins:     rule.RequiresPins,
		Rationale:        rule.Rationale,
		Origin:           "rule:" + rule.ID,
	}
	if rule.PerComponent && len(components) == 1 {
		claim.ID = rule.ID + ":" + components[0].BOMRef
		claim.Title = fmt.Sprintf("%s (%s)", rule.Title, components[0].Name)
		claim.Statement = fmt.Sprintf("%s [%s]", rule.Statement, components[0].BOMRef)
	}
	return withDefaults(claim)
}

func selectComponents(components []Component, selector Selector) []Component {
	var matched []Component
	for _, component := range components {
		if matches(component, selector) {
			matched = append(matched, component)
		}
	}
	sort.SliceStable(matched, func(i, j int) bool { return matched[i].BOMRef < matched[j].BOMRef })
	return matched
}

func matches(component Component, selector Selector) bool {
	if len(selector.BOMRefs) > 0 && !anyEqual(selector.BOMRefs, component.BOMRef) {
		return false
	}
	if len(selector.Types) > 0 && !anyEqual(selector.Types, component.Type) {
		return false
	}
	if len(selector.NameGlobs) > 0 && !anyGlob(selector.NameGlobs, component.Name) {
		return false
	}
	if len(selector.PURLPrefixes) > 0 && !anyPrefix(selector.PURLPrefixes, component.PURL) {
		return false
	}
	if len(selector.TrustZones) > 0 && !anyEqual(selector.TrustZones, component.TrustZone) {
		return false
	}
	if len(selector.EgressClasses) > 0 && !anyEqual(selector.EgressClasses, component.EgressClass) {
		return false
	}
	if len(selector.Criticality) > 0 && !anyEqual(selector.Criticality, component.Criticality) {
		return false
	}
	if selector.ApprovalRequired != nil && *selector.ApprovalRequired != component.ApprovalRequired {
		return false
	}
	for key, want := range selector.Properties {
		if !strings.EqualFold(component.Properties[key], want) {
			return false
		}
	}
	return true
}

func anyEqual(wanted []string, value string) bool {
	for _, candidate := range wanted {
		if strings.EqualFold(strings.TrimSpace(candidate), value) {
			return true
		}
	}
	return false
}

func anyPrefix(prefixes []string, value string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(strings.ToLower(value), strings.ToLower(prefix)) {
			return true
		}
	}
	return false
}

func anyGlob(patterns []string, value string) bool {
	lowered := strings.ToLower(value)
	for _, pattern := range patterns {
		ok, err := filepath.Match(strings.ToLower(strings.TrimSpace(pattern)), lowered)
		if err == nil && ok {
			return true
		}
	}
	return false
}

func rejectDuplicates(claims []Claim) error {
	seen := map[string]struct{}{}
	for _, claim := range claims {
		if _, duplicate := seen[claim.ID]; duplicate {
			return fmt.Errorf("%w: duplicate claim id %s produced by overlapping rules", ErrPlan, claim.ID)
		}
		seen[claim.ID] = struct{}{}
	}
	return nil
}

// digest is the stable identity of a plan: subject, policy and claims.
func (p Plan) digest() (string, error) {
	body := p
	body.PlanID = ""
	body.GeneratedAt = ""
	return evidence.HashValue(body)
}

// Validate checks the plan contract.
func (p Plan) Validate() error {
	if p.PlanID != "" {
		if err := p.CheckIdentity(); err != nil {
			return err
		}
	}
	if p.Schema != "" && p.Schema != PlanSchema {
		return fmt.Errorf("%w: unsupported plan schema %q", ErrPlan, p.Schema)
	}
	if len(p.Claims) == 0 {
		return nil // an empty plan is legal to build and always insufficient to accept
	}
	if err := rejectDuplicates(p.Claims); err != nil {
		return err
	}
	for _, claim := range p.Claims {
		if err := claim.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// CheckIdentity requires a compiled plan and checks its recorded content identity.
func (p Plan) CheckIdentity() error {
	if p.Schema != PlanSchema || !evidence.IsHash(p.PlanID) {
		return fmt.Errorf("%w: a compiled plan with a valid id is required", ErrPlan)
	}
	expected, err := p.digest()
	if err != nil {
		return err
	}
	if p.PlanID != expected {
		return fmt.Errorf("%w: plan id does not match its content", ErrPlan)
	}
	return nil
}

// CheckOverlay validates the actual overlay, including its producer trust settings.
func (p Plan) CheckOverlay(overlay *Overlay) error {
	if overlay == nil {
		if p.Subject.OverlayDigest == "" {
			return nil
		}
		return fmt.Errorf("%w: the overlay used to compile the plan is required", ErrPlan)
	}
	digest, err := overlay.contentDigest()
	if err != nil {
		return err
	}
	if digest != p.Subject.OverlayDigest {
		return fmt.Errorf("%w: actual overlay does not match the plan's overlay digest", ErrPlan)
	}
	return nil
}

// Claim returns a claim by identifier.
func (p Plan) Claim(id string) (Claim, bool) {
	for _, claim := range p.Claims {
		if claim.ID == id {
			return claim, true
		}
	}
	return Claim{}, false
}

// SavePlan writes a plan as JSON.
func (p *Plan) SavePlan(path string) error {
	if p.Schema == "" {
		p.Schema = PlanSchema
	}
	if err := p.CheckIdentity(); err != nil {
		return err
	}
	return saveJSON(path, p)
}

// LoadPlan reads a plan document.
func LoadPlan(path string) (*Plan, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var plan Plan
	if err := parseJSON(data, &plan, path); err != nil {
		return nil, err
	}
	if plan.PlanID == "" {
		return nil, fmt.Errorf("%w: stored plan has no id", ErrPlan)
	}
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	return &plan, nil
}

// saveJSON writes a document atomically with a trailing newline.
func saveJSON(path string, value any) error {
	data, err := evidence.MarshalCanonical(value)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// parseJSON decodes a document, rejecting duplicate keys.
func parseJSON(data []byte, target any, label string) error {
	canonical, err := evidence.Canonical(data)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if err := jsonUnmarshal(canonical, target); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	return nil
}
