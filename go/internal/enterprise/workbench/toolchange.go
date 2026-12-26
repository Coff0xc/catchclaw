package workbench

import (
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/toolchange"
)

func toolchangeModule() module {
	return module{sample: toolchange.Sample, scenario: toolchange.Scenario, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := toolchange.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r}, nil
	}}
}

func toolchangeSignals(r toolchange.Report, emit func(triageRow)) {
	const decision = "needs_evidence"
	for _, d := range r.Deployments {
		if d.ExpectedTasks > d.Tasks || len(d.Expansion) > 0 && len(d.Impacts) == 0 {
			emit(triageRow{Group: signalGroup(decision), Decision: decision, Subject: d.DeploymentID, Owner: d.OwnerRef,
				Context: d.BindingID, Reason: strings.Join(d.Expansion, "/"),
				Label: &catalog.Text{EN: "Check the task and dependency inventory.", ZH: "核对任务和依赖清单。"}})
		}
		for _, f := range d.Impacts {
			reason := "tool_change"
			if f.Mode == "expanded" {
				reason = "incomplete_graph"
			}
			if len(f.Uncovered) > 0 {
				reason += "/missing_source"
			}
			emit(triageRow{Group: signalGroup(decision), Decision: decision, Subject: f.TaskID, Owner: d.OwnerRef, Context: d.DeploymentID,
				Reason: reason, TargetID: "task." + f.TaskID, Label: &f.Headline})
		}
	}
}
