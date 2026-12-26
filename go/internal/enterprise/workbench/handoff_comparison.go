package workbench

import "github.com/Coff0xc/catchclaw/go/internal/enterprise/handoff"

func handoffModule() module {
	return module{
		sample: handoff.Sample, scenario: handoff.Scenario,
		evaluate: func(raw []byte, _ snapshot) (analysis, error) {
			r, err := handoff.Evaluate(raw)
			if err != nil {
				return analysis{}, err
			}
			return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r}, nil
		},
	}
}

// A failed comparison calls for process review. It cannot change a live
// deployment's security status or reopen its case.
func handoffSignals(r handoff.Report, emit func(triageRow)) {
	if r.State == "met" {
		return
	}
	decision := "needs_evidence"
	if r.State == "stop" {
		decision = "failed"
	}
	emit(triageRow{Group: signalGroup(decision), Decision: decision, Subject: r.ServiceRef, Context: r.LabelRef,
		Reason: r.Reason, Label: &r.Action})
}
