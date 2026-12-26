package workbench

import (
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/calibration"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

func calibrationModule() module {
	return module{
		sample: calibration.Sample, scenario: calibration.Scenario,
		evaluate: func(raw []byte, _ snapshot) (analysis, error) {
			r, err := calibration.Evaluate(raw)
			if err != nil {
				return analysis{}, err
			}
			return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r}, nil
		},
	}
}

// Regressions are evaluation tasks. They never reopen live business cases.
func calibrationSignals(r calibration.Report, emit func(triageRow)) {
	if r.State != "comparable" {
		label := catalog.Text{EN: "Compare the workflow inputs before using their scores", ZH: "先核对两个流程的输入是否可比"}
		if r.State == "blocked" {
			label = catalog.Text{EN: "Verify the evaluation permission", ZH: "核实评测授权"}
		}
		emit(triageRow{Subject: "calibration", Group: "incomplete", Decision: "needs_evidence", Reason: r.State, Label: &label})
		return
	}
	for _, item := range r.Pairs {
		if item.State != "regression" {
			continue
		}
		label := catalog.Text{EN: "A previously denied test request went through", ZH: "原本被拒的受限测试请求已放行"}
		if item.Candidate == "business_blocked" {
			label = catalog.Text{EN: "A legitimate test request is now blocked", ZH: "原本正常的测试请求现被拒绝"}
		}
		emit(triageRow{Subject: item.SampleID, Context: item.Scenario + " / " + item.Language,
			Group: "evaluation", Decision: "failed", Reason: item.Reason, Label: &label})
	}
	for _, group := range r.Strata {
		if group.State == "unknown" {
			emit(triageRow{Subject: group.Scenario, Context: group.Language, Group: "incomplete",
				Decision: "needs_evidence", Reason: group.Reason, Label: &catalog.Text{EN: "Check case coverage and independent sample size", ZH: "核对证据完整性和独立样本量"}})
		}
	}
}
