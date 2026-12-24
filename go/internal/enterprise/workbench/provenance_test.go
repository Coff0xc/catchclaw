package workbench

import (
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/provenance"
)

func TestProvenanceOfflineAndWorkbench(t *testing.T) {
	scenarios := []string{"default", "missing-version", "alias-conflict", "foreign-version", "unknown-predicate", "missing-statement", "other-subject", "vex-conflict", "untrusted-builder", "missing-material", "other-process", "untrusted-key", "missing-proof", "expired-proof", "scope-mismatch", "tampered", "affected"}
	checkOfflineModule(t, "provenance", provenance.Evaluate, scenarios, 0, 0, func(scenario string, r provenance.Report) {
		var rows []triageRow
		provenanceSignals(r, func(v triageRow) { rows = append(rows, v) })
		if len(rows) != r.Summary.Pending+r.Summary.Violations || len(r.Findings) != 6 {
			t.Fatal("dropped or phantom findings", scenario)
		}
		for _, v := range rows {
			if v.Owner != r.OwnerRef || v.Subject != r.DeploymentID || v.Label == nil || v.Label.ZH == "" || v.Label.EN == "" || v.CaseID != "" || (v.Group == "risk") != (scenario == "affected") {
				t.Fatal("unsupported conclusion", v)
			}
		}
		switch scenario {
		case "default":
			if r.Summary.Verified != 6 || r.Summary.Subjects != 2 || r.Summary.Matched != 1 || r.Build.Signature != "trusted" {
				t.Fatal("incomplete sample")
			}
		case "untrusted-builder", "missing-material", "other-process":
			if r.Build.Signature != "trusted" || r.Summary.Pending != 1 {
				t.Fatal("signature promoted incomplete build")
			}
		case "affected":
			if len(rows) != 1 || rows[0].Decision != "confirmed_risk" {
				t.Fatal("advisory hidden")
			}
		default:
			if r.Summary.Pending == 0 {
				t.Fatal("missing material was not detected", scenario)
			}
		}
	})
}
