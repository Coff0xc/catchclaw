package workbench

import (
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/changeimpact"
)

func TestChangeImpactCounterfactualsAndRecovery(t *testing.T) {
	scenarios := []string{"default", "tool", "model", "policy", "semantic-noop", "missing-edge", "damaged-index", "stale-index", "disagreement", "missing-primary-edge", "before-correction", "corrected", "before-revocation", "revoked", "scope-loss", "missing-fact", "retry", "legacy", "rollback"}
	checkOfflineModule(t, "changeimpact", changeimpact.Evaluate, scenarios, 5, 0, func(name string, r changeimpact.Report) {
		s := r.Summary
		if !r.SuggestionsOnly || r.CanExecute || r.CanClose || s.FullVisited != 8 || s.DeclaredTasks != 8 {
			t.Fatal(name, "invalid review boundary")
		}
		var review, gaps int
		changeImpactSignals(r, func(v triageRow) {
			if v.CaseID != "" || v.Subject == "" || v.Assignee != "" {
				t.Fatal("fabricated case or assignment")
			}
			switch v.Group {
			case "review":
				review++
			case "incomplete":
				gaps++
			default:
				t.Fatal(v.Group)
			}
		})
		if review != s.Affected || gaps != s.Unknown {
			t.Fatal(name, "queue drift", review, gaps, s)
		}
		switch name {
		case "default", "retry":
			if s.Affected != 5 || s.CriticalExpected != 3 || s.Entered != 4 || s.Left != 2 || s.MissedAfter != 0 || r.Method != "incremental" {
				t.Fatal(name, s)
			}
		case "missing-edge", "disagreement":
			if r.Method != "full" || s.CriticalMissedBefore != 1 || s.MissedAfter != 0 || s.Affected != 5 {
				t.Fatal(name, s)
			}
		case "revoked", "scope-loss":
			if r.PrimaryCoverage != "unverified" || s.Evaluated != 4 || s.Affected != 3 || s.CriticalMissedAfter != 1 {
				t.Fatal(name, s)
			}
			for _, v := range r.Tasks {
				if !v.Authorized && (v.AgentID != "" || len(v.Evidence) > 0) {
					t.Fatal(name, "disclosed withdrawn relationship")
				}
			}
		case "legacy", "rollback":
			if r.Method != "full" || r.IncrementalAvailable || s.MissedAfter != 0 {
				t.Fatal(name, s)
			}
		}
	})
}
