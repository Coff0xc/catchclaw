package workbench

import (
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/provenance"
)

func provenanceModule() module {
	return module{sample: provenance.Sample, scenario: provenance.Scenario, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := provenance.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r}, nil
	}}
}

func provenanceSignals(r provenance.Report, emit func(triageRow)) {
	for _, f := range r.Findings {
		if f.Decision == "verified" {
			continue
		}
		decision := "needs_evidence"
		if f.Decision == "violation" {
			decision = "confirmed_risk"
		}
		emit(triageRow{Group: signalGroup(decision), Decision: decision, Subject: r.DeploymentID, Context: f.Rule + " / " + r.DependencyID,
			Reason: strings.Join(f.Reasons, "/"), Owner: r.OwnerRef, Label: &f.Headline})
	}
}
