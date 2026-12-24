package workbench

import (
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/governance"
)

func governanceModule() module {
	return module{sample: governance.Sample, scenario: governance.Scenario, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := governance.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		record := analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r}
		if r.State != "blocked" {
			record.embedded = embeddedInput("regression", raw)
		}
		return record, nil
	}}
}

func governanceSignals(r governance.Report, emit func(triageRow)) {
	group := "review"
	switch r.State {
	case "recorded":
		group = "monitor"
	case "blocked", "pending", "invalid":
		group = "incomplete"
	}
	emit(triageRow{Group: group, Decision: r.State, Subject: r.Release.ReleaseRef, Context: r.Release.UseRef, Owner: r.Release.OwnerRef, Reason: r.Reason, Label: &r.Action})
}
