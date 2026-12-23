// Package remediation previews local synthetic binding changes.
package remediation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const templateSchema = "catchclaw.read-only-binding-template/v1"

type Target struct {
	DeploymentID string `json:"deployment_id"`
	Release      string `json:"release"`
}

// Template declares the entire synthetic connector scope and a pre-existing
// read-only binding. The model permits only direct read and update grants on one resource.
type Template struct {
	Schema                    string     `json:"schema"`
	Scope                     risk.Scope `json:"scope"`
	ExpectedEffectiveRevision string     `json:"expected_effective_revision"`
	BindingCoverage           string     `json:"binding_coverage"`
	Resource                  string     `json:"resource"`
	SharedBinding             string     `json:"shared_binding"`
	ReadOnlyBinding           string     `json:"read_only_binding"`
	Targets                   []Target   `json:"targets"`
	ReviewRole                string     `json:"review_role"`
	ReviewExpiresAt           time.Time  `json:"review_expires_at"`
}

func ParseTemplate(data []byte) (Template, error) {
	var template Template
	if !json.Valid(data) {
		return template, fmt.Errorf("binding template must be a single JSON document")
	}
	canonical, err := evidence.Canonical(data)
	if err != nil {
		return template, fmt.Errorf("decode binding template: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&template); err != nil {
		return template, fmt.Errorf("decode binding template: %w", err)
	}
	return template, template.validate()
}

func (t Template) validate() error {
	if t.Schema != templateSchema || !t.Scope.Valid() || t.ExpectedEffectiveRevision == "" ||
		t.BindingCoverage != "complete_direct_only" || t.Resource == "" || strings.ContainsAny(t.Resource, "*?") ||
		t.SharedBinding == "" || t.ReadOnlyBinding == "" || t.SharedBinding == t.ReadOnlyBinding ||
		t.ReviewRole == "" || t.ReviewExpiresAt.IsZero() || len(t.Targets) == 0 {
		return fmt.Errorf("expected a scoped direct-only binding template with revisions, targets and review requirements")
	}
	seen := make(map[string]bool, len(t.Targets))
	for _, target := range t.Targets {
		if target.DeploymentID == "" || target.Release == "" || seen[target.DeploymentID] {
			return fmt.Errorf("binding targets require unique deployment IDs and nonempty releases")
		}
		seen[target.DeploymentID] = true
	}
	return nil
}
