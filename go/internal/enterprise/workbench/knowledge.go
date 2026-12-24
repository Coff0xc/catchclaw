package workbench

import (
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/knowledge"
)

func knowledgeModule() module {
	return module{sample: knowledge.Sample, scenario: knowledge.Scenario, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := knowledge.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r}, nil
	}}
}

func knowledgeSignals(r knowledge.Report, emit func(triageRow)) {
	// Findings are ordered by path and effective call time. Preserve each
	// event in the report. An independently verified cleanup retires prior
	// violations on that path only. An unresolved gap stays available for
	// follow-up even when the path is subsequently repaired.
	repaired := map[string]int{}
	for i, f := range r.Findings {
		if f.Lifecycle == "repaired" {
			repaired[f.PathID] = i + 1
		}
	}
	for i, f := range r.Findings {
		if f.Decision == "verified" || f.Decision == "violation" && i < repaired[f.PathID] {
			continue
		}
		decision := "needs_evidence"
		if f.Decision == "violation" {
			decision = "confirmed_risk"
		}
		reasons := slices.Concat(f.Reasons, f.Gaps)
		emit(triageRow{Group: signalGroup(decision), Decision: decision, Subject: f.DocumentID, Context: f.SubjectID + " / " + f.CallID, Reason: strings.Join(reasons, "/"), Owner: f.OwnerRef, TargetID: "call." + f.CallID, Label: &f.Headline})
	}
}
