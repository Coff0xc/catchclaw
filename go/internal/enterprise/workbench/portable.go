package workbench

import (
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/portable"
)

func portableModule() module {
	return module{sample: portable.Sample, alternate: portable.TraceSample, scenario: portable.TraceScenario, transient: true, dependsOn: []string{"catalog"}, evaluate: func(raw []byte, w snapshot) (analysis, error) {
		var report portable.Report
		var err error
		if assets, ok := w.analyses["catalog"].report.(catalog.Report); ok {
			report, err = portable.EvaluateWithCatalog(raw, assets)
		} else {
			report, err = portable.Evaluate(raw)
		}
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{report.TenantID, report.Region, report.Environment}, at: report.At, knownAt: report.KnownAt, report: report}, nil
	}}
}
