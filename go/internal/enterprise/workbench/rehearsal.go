package workbench

import (
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/rehearsal"
)

func rehearsalModule() module {
	return module{sample: rehearsal.Sample, scenario: rehearsal.Scenario, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := rehearsal.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r, embedded: embeddedInput("crm", raw)}, nil
	}}
}

func rehearsalSignals(r rehearsal.Report, emit func(triageRow)) {
	if r.Decision == "passed" {
		return
	}
	group := "evaluation"
	decision := "drill_" + r.Decision
	if r.Decision == "pending" {
		group = "incomplete"
		decision = "needs_evidence"
	}
	emit(triageRow{Group: group, Decision: decision, Reason: r.ReasonCode, Subject: r.OwnerRef, Context: r.Drill.DeploymentID, Owner: r.OwnerRef,
		Label: &catalog.Text{ZH: r.ActionZH, EN: r.ActionEN}})
}
