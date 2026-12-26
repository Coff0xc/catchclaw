package workbench

import (
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/toolchange"
)

func TestToolChangeOfflineModule(t *testing.T) {
	scenarios := []string{"default", "key-order", "required", "output", "description", "version", "protocol", "missing-edge", "cycle", "before-revocation", "no-source", "both-deployments"}
	checkOfflineModule(t, "toolchange", toolchange.Evaluate, scenarios, 4, 4, func(name string, r toolchange.Report) {
		if !r.SuggestionsOnly || r.Summary.Disagreements != 0 {
			t.Fatal(name, r.Summary)
		}
		seen := map[string]bool{}
		toolchangeSignals(r, func(row triageRow) {
			if row.Decision != "needs_evidence" || row.TargetID != "task."+row.Subject || seen[row.TargetID] || row.Owner == "" {
				t.Fatal(name, row)
			}
			seen[row.TargetID] = true
		})
		if len(seen) != r.Summary.Affected {
			t.Fatal(name, len(seen))
		}
	})
}

func TestToolChangeInventoryGap(t *testing.T) {
	r, err := toolchange.Evaluate(toolchange.Sample())
	if err != nil {
		t.Fatal(err)
	}
	r.Deployments[0].Tasks = 0
	r.Deployments[0].Impacts = nil
	r.Deployments[0].Expansion = []string{"missing_tasks"}
	var rows []triageRow
	toolchangeSignals(r, func(row triageRow) { rows = append(rows, row) })
	if len(rows) != 1 || rows[0].Decision != "needs_evidence" || rows[0].TargetID != "" || rows[0].Subject != "support" {
		t.Fatal(rows)
	}
}
