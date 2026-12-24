package workbench

import (
	"encoding/json"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/usage"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The paired inventory is the exact approved input to the budget example.
// Loading a different catalog withdraws the cross-link without changing the
// self-contained evidence for either analysis.
func usageInventory(raw []byte) ([]byte, error) {
	var envelope struct {
		Assets json.RawMessage `json:"assets"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, err
	}
	return envelope.Assets, nil
}

func sampleUsageInventory() []byte {
	raw, _ := usageInventory(usage.Sample())
	return raw
}

func usageModule() module {
	return module{sample: usage.Sample, scenario: usage.Scenario, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := usage.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		input, err := usageInventory(raw)
		if err != nil {
			return analysis{}, err
		}
		ref, err := evidence.HashJSON(input)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r, inventoryRef: ref}, nil
	}}
}

func (w snapshot) usageDeployment() string {
	budget, assets := w.analyses["usage"], w.analyses["catalog"]
	if budget.inventoryRef == "" || budget.inventoryRef != assets.inventoryRef ||
		budget.scope != assets.scope || !budget.at.Equal(assets.at) || !budget.knownAt.Equal(assets.knownAt) {
		return ""
	}
	r, ok := budget.report.(usage.Report)
	c, loaded := assets.report.(catalog.Report)
	if !ok || !loaded || len(c.Assets) != 1 || len(c.Bindings) != 1 {
		return ""
	}
	a, b := c.Assets[0], c.Bindings[0]
	if a.ID != r.DeploymentID || a.Key != r.DeploymentKey || a.Owner != r.OwnerRef ||
		b.Endpoint != r.Binding.Endpoint || b.AssetID != a.ID || b.Evidence != r.Binding.Evidence ||
		!b.Covers(r.WindowStart, r.KnownAt) || !b.Covers(r.WindowEnd, r.KnownAt) ||
		!slices.ContainsFunc(c.Sources, func(s catalog.SourceStatus) bool {
			return s.ID == r.InventorySource.ID && s.Connector == r.InventorySource.Connector &&
				s.Authority == r.InventorySource.Authority && s.State == "reported"
		}) {
		return ""
	}
	return a.ID
}
