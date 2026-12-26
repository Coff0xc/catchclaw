package workbench

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/priority"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/refundreview"
)

// This constructor accepts a fixed scenario name only. An uploaded report
// can receive a blank template, never a generated effectiveness receipt.
func priorityScenario(name string) ([]byte, error) {
	scope := boundary{"example-enterprise", "eu-demo", "prod-sim"}
	var files []Artifact
	var err error
	switch name {
	case "refund", "refund-no-ledger":
		scope.TenantID = "demo-eu"
		files, err = priorityRefund(name)
	case "default", "missing", "revoked", "expired", "duplicate", "self-reported":
		files, err = sampleReports()
	case "shared-mcp":
		files, err = demoAdvisoryFiles()
	case "discovery", "upgrade", "rollback":
		files, err = exercise(name)
	default:
		return nil, errors.New("unknown priority exercise")
	}
	if err != nil {
		return nil, err
	}
	selected, err := scope.filterSamples(files)
	if err != nil {
		return nil, err
	}
	w, err := (snapshot{}).merge(selected)
	if err != nil {
		return nil, err
	}
	anchors, err := w.priorityAnchors(scope)
	if err != nil {
		return nil, err
	}
	b := blankPriorityInput(scope, anchors)
	for _, f := range selected {
		b.Reports = append(b.Reports, f.Raw)
	}
	for i, a := range anchors {
		c := &b.Contexts[i]
		c.Source = priority.Source{ID: "demo-classification", Authority: "demo-data-steward", Evidence: "grade-" + a.CaseID}
		c.Sensitivity, c.Criticality = "internal", "standard"
		switch a.Subject {
		case "mcp-live", "support-mcp", "T-17":
			c.Sensitivity, c.Criticality = "restricted", "critical"
		case "mcp-unknown":
			c.Criticality = "critical"
		case "mcp-secondary":
			if a.Kind != "supply" || a.Version == "" || a.Round != 1 {
				return nil, errors.New("unexpected secondary MCP binding")
			}
			window := catalog.Window{ValidFrom: a.At, KnownAt: a.KnownAt, ValidUntil: b.At.Add(time.Hour)}
			control := priority.Control{ID: "demo-isolation", Binding: a.Binding, Window: window,
				Source: priority.Source{ID: "demo-configuration", Authority: "network-team", Evidence: "isolation-change-2"}}
			readback := priority.Readback{Binding: a.Binding, Window: window, State: "effective",
				Source:    priority.Source{ID: "demo-receipt", Authority: "audit-team", Evidence: "isolation-readback-2"},
				ControlID: control.ID, ClaimRef: control.Source.Evidence}
			control.Readback = &readback
			switch name {
			case "expired":
				control.Window.ValidUntil = b.At
			case "revoked":
				control.Window.RevokedAt, control.Window.RevocationKnownAt = b.At, b.KnownAt
			case "self-reported":
				control.Readback = nil
			}
			c.Control = &control
		}
	}
	switch name {
	case "duplicate":
		b.Reports = append(b.Reports, b.Reports[0])
		b.Contexts = append(b.Contexts, b.Contexts[0])
	case "missing":
		b.Contexts = []priority.Context{}
	}
	return json.MarshalIndent(b, "", "  ")
}

// Keep the same task and violated decision. Remove the ledger from the
// late-revocation evidence before recomputation, never from a signed-off
// finding or the original case in the caller's workspace.
func priorityRefund(name string) ([]Artifact, error) {
	raw := refundreview.Sample()
	if name == "refund-no-ledger" {
		src, err := refundreview.Scenario("late-revocation")
		var input refundreview.Input
		if err != nil || json.Unmarshal(src, &input) != nil {
			return nil, errors.New("invalid refund exercise")
		}
		input.Exports = slices.DeleteFunc(input.Exports, func(packet json.RawMessage) bool {
			var head struct {
				Schema string `json:"schema"`
			}
			return json.Unmarshal(packet, &head) == nil && head.Schema == ingest.BehaviorLedgerSchema
		})
		raw, err = json.Marshal(input)
		if err != nil {
			return nil, err
		}
	}
	r, err := refundreview.Evaluate(raw)
	if err != nil || r.Decision != "violated" {
		return nil, errors.New("expected a supported refund violation")
	}
	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return []Artifact{{Filename: "refund-behavior.json", Raw: body}}, nil
}
