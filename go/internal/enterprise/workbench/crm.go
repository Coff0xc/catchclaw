package workbench

import (
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
)

func crmModule() module {
	return module{sample: crmreview.Sample, scenario: func(name string) ([]byte, error) {
		return crmreview.Scenario(strings.ReplaceAll(name, "-", "_"))
	}, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := crmreview.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r, match: matchDigest(raw)}, nil
	}}
}
