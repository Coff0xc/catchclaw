package workbench

import (
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/changeimpact"
)

func changeImpactModule() module {
	return module{sample: changeimpact.Sample, scenario: changeimpact.Scenario, transient: true,
		evaluate: func(raw []byte, _ snapshot) (analysis, error) {
			r, err := changeimpact.Evaluate(raw)
			if err != nil {
				return analysis{}, err
			}
			return analysis{scope: boundary(r.Scope), at: r.At, knownAt: r.KnownAt, report: r}, nil
		}}
}

// Never turn a missing edge or an expected label into an observed event.
func changeImpactSignals(r changeimpact.Report, emit func(triageRow)) {
	for _, v := range r.Tasks {
		row := triageRow{Subject: v.TaskID, Context: v.DeploymentID, Owner: v.OwnerRef, Decision: v.Status}
		switch v.Status {
		case "review":
			row.Group = "review"
			row.Label = &catalog.Text{EN: "Check this task after the change", ZH: "变更后复核此任务"}
		case "unverified":
			row.Group = "incomplete"
			row.Label = &catalog.Text{EN: "Confirm authority and task evidence", ZH: "核实任务授权与依据"}
		default:
			continue
		}
		emit(row)
	}
	if r.Summary.Unlisted > 0 {
		emit(triageRow{Group: "incomplete", Subject: "changeimpact", Decision: "unverified", Label: &catalog.Text{EN: "Obtain the missing task list", ZH: "补齐缺少的任务清单"}})
	}
}
