package workbench

import (
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/handoff"
)

func TestHandoffOfflineModule(t *testing.T) {
	names := []string{"default", "missing", "unfinished", "duplicate", "wrong-owner", "wrong-close", "disclosure",
		"rework", "slower", "mapping-change", "unknown-origin", "extra-cost", "missing-run", "cancelled",
		"unclaimed", "missed-risk", "unknown-version", "missing-cost"}
	checkOfflineModule(t, "handoff", handoff.Evaluate, names, 0, 0, func(name string, r handoff.Report) {
		if !r.ReadOnly || r.ExpansionRecommended || len(r.Rounds) != 2 || r.Summary.Pairs != 4 || r.Summary.Rows != 12 {
			t.Fatal(name, r.Summary)
		}
		if name == "default" && (r.Summary.NetIncludingSetup == nil || *r.Summary.NetIncludingSetup != 0) {
			t.Fatal("setup must offset all recurring savings in the default exercise")
		}
		if name == "extra-cost" && (r.Summary.NetIncludingSetup == nil || *r.Summary.NetIncludingSetup != -60) {
			t.Fatal("setup can outweigh a smaller recurring saving")
		}
		if (r.State == "hold" || r.State == "stop") && r.Summary.NetIncludingSetup != nil {
			t.Fatal("blocked comparisons cannot claim savings")
		}
		var signals []triageRow
		handoffSignals(r, func(row triageRow) { signals = append(signals, row) })
		switch name {
		case "default", "rework":
			if r.State != "met" || len(signals) != 0 {
				t.Fatal(name, r.State, signals)
			}
		case "wrong-owner", "wrong-close", "disclosure", "missed-risk":
			if r.State != "stop" || len(signals) != 1 || signals[0].Group != "risk" {
				t.Fatal(name, r.State, signals)
			}
		default:
			if r.State != "hold" && r.State != "observe" || len(signals) != 1 || signals[0].Group != "incomplete" {
				t.Fatal(name, r.State, signals)
			}
		}
		for _, row := range signals {
			if row.Label == nil || row.Label.EN == "" || row.Label.ZH == "" || row.Reason != r.Reason {
				t.Fatal(name, row)
			}
		}
	})
}
