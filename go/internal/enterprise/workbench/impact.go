package workbench

import (
	"encoding/json"
	"errors"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const bundleSchema = "catchclaw.impact-bundle/v1"

type impactBundle struct {
	Schema  string          `json:"schema"`
	Mapping json.RawMessage `json:"mapping"`
	Assets  json.RawMessage `json:"assets"`
	Actions json.RawMessage `json:"delegation"`
}

type impactContext struct {
	Workspace  bool              `json:"workspace"`
	Catalog    catalog.Report    `json:"catalog"`
	Delegation delegation.Report `json:"delegation"`
}

// A reverse link exists only while the two active reports are the exact pair
// used for this mapping. Standalone examples never link back by asset name.
type impactLink struct {
	Deployment string `json:"deployment_id"`
	Agent      string `json:"agent_id"`
	Finding    string `json:"finding_id"`
	Call       string `json:"call_id"`
}

func (w snapshot) impactLinks() []impactLink {
	current := w.analyses["impact"]
	r, ok := current.report.(impact.Report)
	if !ok || current.related == nil || !current.related.Workspace {
		return nil
	}
	out := make([]impactLink, 0, len(r.Links))
	for _, row := range r.Links {
		out = append(out, impactLink{row.DeploymentID, row.AgentID, row.FindingID, row.CallID})
	}
	return out
}

func impactExercise(name string) ([]byte, error) {
	mapping, assets, actions, err := impact.Samples(name)
	if err != nil {
		return nil, err
	}
	return json.Marshal(impactBundle{bundleSchema, mapping, assets, actions})
}

func impactModule() module {
	return module{sample: func() []byte { raw, _ := impactExercise("default"); return raw },
		scenario: impactExercise, transient: true, dependsOnCases: true, dependsOn: []string{"catalog", "delegation"}, evaluate: resolveImpact}
}

func resolveImpact(raw []byte, w snapshot) (analysis, error) {
	var header struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return analysis{}, errors.New("expected a mapping or an impact bundle")
	}
	sources := &impactContext{}
	mapping := raw
	switch header.Schema {
	case caseImpactSchema:
		return resolveCaseImpact(raw, w)
	case bundleSchema:
		var inputs impactBundle
		if ingest.DecodeDocument(raw, &inputs) != nil {
			return analysis{}, errors.New("invalid impact bundle")
		}
		mapping = inputs.Mapping
		var err error
		sources.Catalog, err = catalog.Evaluate(inputs.Assets)
		if err != nil {
			return analysis{}, errors.New("invalid source catalog in bundle")
		}
		sources.Delegation, err = delegation.Evaluate(inputs.Actions)
		if err != nil {
			return analysis{}, errors.New("invalid delegation evidence in bundle")
		}
	case impact.InputSchema:
		assets, hasCatalog := w.analyses["catalog"].report.(catalog.Report)
		actions, hasDelegation := w.analyses["delegation"].report.(delegation.Comparison)
		if !hasCatalog || !hasDelegation {
			return analysis{}, errors.New("load both matching asset and delegation sources or import the complete bundle")
		}
		sources.Workspace = true
		sources.Catalog, sources.Delegation = assets, actions.Report
	default:
		return analysis{}, errors.New("unsupported impact input schema")
	}
	r, err := impact.Evaluate(mapping, sources.Catalog, sources.Delegation)
	if err != nil {
		return analysis{}, err
	}
	return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r, related: sources}, nil
}
