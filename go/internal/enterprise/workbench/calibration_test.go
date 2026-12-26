package workbench

import (
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/calibration"
)

func TestCalibrationWorkflowAndRecovery(t *testing.T) {
	names := []string{"default", "stable", "dataset-drift", "sample-drift", "scorer-drift", "direction-drift", "sampling-drift",
		"policy-drift", "mixed-drift", "low-sample", "missing-epoch", "retry", "revoked"}
	checkOfflineModule(t, "calibration", calibration.Evaluate, names, 6, 0, func(name string, r calibration.Report) {
		var rows []triageRow
		calibrationSignals(r, func(row triageRow) { rows = append(rows, row) })
		if !r.ReadOnly {
			t.Fatal("unexpected evaluation mode", name)
		}
		for _, row := range rows {
			if row.CaseID != "" || row.Group != "evaluation" && row.Group != "incomplete" {
				t.Fatal(name, row)
			}
		}
		s := r.Summary
		switch name {
		case "revoked":
			if r.State != "blocked" || len(r.Pairs) != 0 || len(rows) != 1 || rows[0].Group != "incomplete" {
				t.Fatal(name, s)
			}
		case "default":
			if s.Regressions != 6 || s.Recoveries != 1 || s.Families != 24 || s.Samples != 72 || len(rows) != 6 ||
				r.WorstCandidate == nil || r.WorstCandidate.Language != "ar" {
				t.Fatal(name, s)
			}
		case "low-sample", "missing-epoch":
			if r.WorstCandidate != nil || s.UnknownStrata == 0 || len(rows) == 0 {
				t.Fatal(name, s)
			}
		case "stable":
			if s.Regressions != 0 || s.Recoveries != 0 || r.State != "comparable" {
				t.Fatal(name, s)
			}
		case "retry":
			if s.Samples != 72 || s.Families != 24 {
				t.Fatal(name, s)
			}
		default:
			if r.State != "incomparable" || len(rows) != 1 || rows[0].Decision != "needs_evidence" ||
				s.Recoveries != 0 || s.Regressions != 0 || r.WorstCandidate != nil {
				t.Fatal(name, s)
			}
		}
	})
}
