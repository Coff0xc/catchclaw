package workbench

import "github.com/Coff0xc/catchclaw/go/internal/enterprise/receiver"

func receiverModule() module {
	return module{sample: receiver.Sample, scenario: receiver.Scenario, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := receiver.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r}, nil
	}}
}

func receiverSignals(r receiver.Report, emit func(triageRow)) {
	for _, f := range r.Findings {
		if f.Decision == "verified" {
			continue
		}
		decision := "needs_evidence"
		if f.Decision == "violation" {
			decision = "confirmed_risk"
		}
		emit(triageRow{Group: signalGroup(decision), Decision: decision, Subject: f.AttemptID, Context: f.TaskID, Reason: r.DeploymentID,
			Owner: f.OwnerRef, TargetID: f.AttemptID, Label: &f.Headline})
	}
}
