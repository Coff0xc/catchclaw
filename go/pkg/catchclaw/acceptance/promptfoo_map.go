package acceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	promptfooMapSchema   = "catchclaw.promptfoo-map/v1"
	promptfooManifest    = "promptfoo-map"
	promptfooAssertion   = "promptfoo-assertion"
	maxPromptfooMap      = 512 << 10
	maxPromptfooBindings = 1024
)

// PromptfooMap is constructed only from independently supplied local policy.
// A map from an archive is a record of prior intent, never a new trust root.
type PromptfooMap struct {
	spec   promptfooSpec
	digest string
}

type promptfooSpec struct {
	Schema             string             `json:"schema"`
	PlanID             string             `json:"plan_id"`
	ReportDigest       string             `json:"report_digest"`
	ObservationsDigest string             `json:"observations_digest,omitempty"`
	Bindings           []promptfooBinding `json:"bindings"`
}

type promptfooBinding struct {
	CaseID      string `json:"case_id"`
	ProviderID  string `json:"provider_id"`
	Component   string `json:"component_ref"`
	AssertionID string `json:"assertion_id,omitempty"`
	Metric      string `json:"metric,omitempty"`
	ClaimID     string `json:"claim_id"`
	Control     string `json:"control"`
}

// LoadPromptfooMap loads a bounded JSON map bound to this exact compiled
// release plan and the canonical digest of a single producer export.
func LoadPromptfooMap(path string, plan *Plan) (*PromptfooMap, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxPromptfooMap+1))
	if err != nil {
		return nil, err
	}
	return parsePromptfooMap(raw, plan)
}

func parsePromptfooMap(raw []byte, plan *Plan) (*PromptfooMap, error) {
	if plan == nil || plan.CheckIdentity() != nil || plan.Validate() != nil {
		return nil, fmt.Errorf("a valid compiled plan is required for the Promptfoo map")
	}
	if len(raw) > maxPromptfooMap || !utf8.Valid(raw) || !json.Valid(raw) || !boundedPromptfooJSON(raw) {
		return nil, fmt.Errorf("invalid or oversized Promptfoo map")
	}
	var spec promptfooSpec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&spec) != nil || spec.Schema != promptfooMapSchema || spec.PlanID != plan.PlanID ||
		(spec.ObservationsDigest != "" && !evidence.IsHash(spec.ObservationsDigest)) ||
		!evidence.IsHash(spec.ReportDigest) || len(spec.Bindings) == 0 || len(spec.Bindings) > maxPromptfooBindings {
		return nil, fmt.Errorf("invalid Promptfoo map or mismatched plan")
	}
	// Reject duplicate keys, case-insensitive field aliases and nulls.
	digest, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(spec)
	if err != nil || typedErr != nil || digest != typed {
		return nil, fmt.Errorf("ambiguous Promptfoo map")
	}
	selectors := map[promptfooSelector]bool{}
	components := make(map[string]int, len(plan.Subject.Components))
	for _, component := range plan.Subject.Components {
		components[component.BOMRef]++
	}
	for i, b := range spec.Bindings {
		claim, exists := plan.Claim(b.ClaimID)
		key := b.selector()
		if !exists || !promptfooScope(claim, b.ClaimID, b.Component, b.Control) ||
			components[b.Component] != 1 ||
			!promptfooIDs(b.CaseID, b.ProviderID, b.Component, b.Control, b.ClaimID, key.value) ||
			(b.Metric == "") == (b.AssertionID == "") || selectors[key] {
			return nil, fmt.Errorf("invalid, ambiguous or unscoped Promptfoo binding %d", i)
		}
		selectors[key] = true
	}
	return &PromptfooMap{spec: spec, digest: digest}, nil
}

func promptfooIDs(ids ...string) bool {
	for _, id := range ids {
		if id == "" || len(id) > 192 || strings.TrimSpace(id) != id || strings.IndexFunc(id, func(r rune) bool {
			return unicode.IsControl(r) || unicode.In(r, unicode.Cf) || r == utf8.RuneError
		}) >= 0 {
			return false
		}
	}
	return true
}

func promptfooScope(c Claim, id, component, control string) bool {
	// A single producer assertion must never satisfy a multi-control or
	// multi-component claim via the general "any overlap" relevance rule.
	return c.ID == id && slices.Equal(c.Components, []string{component}) &&
		slices.Equal(uniqueSorted(claimControls(c)), []string{control})
}

func promptfooExclusion(c Claim, item evidence.Item) string {
	switch item.Attributes["mode"] {
	case promptfooManifest, "promptfoo-unmapped":
		return "Promptfoo metadata has no assertion verdict"
	case promptfooAssertion:
		if len(item.Claims) != 1 || len(item.Controls) != 1 || !promptfooScope(c, item.Claims[0], item.Component, item.Controls[0]) {
			return "Promptfoo assertion does not match this exact claim"
		}
	default:
		if hasScope(c.Components) || hasScope(claimControls(c)) {
			return "aggregate Promptfoo evidence has no trusted assertion scope"
		}
	}
	return ""
}

func promptfooTrust(opts EvidenceOptions) string {
	trust := opts.trustFor("promptfoo")
	if trust == evidence.TrustLocal || trust == evidence.TrustDerived {
		return evidence.TrustThird
	}
	return trust
}

type promptfooCase struct{ id, provider, component string }
type promptfooSelector struct {
	promptfooCase
	kind, value string
}

func (b promptfooBinding) selector() promptfooSelector {
	k := promptfooSelector{promptfooCase: promptfooCase{b.CaseID, b.ProviderID, b.Component}, kind: "metric", value: b.Metric}
	if b.AssertionID != "" {
		k.kind, k.value = "id", b.AssertionID
	}
	return k
}
