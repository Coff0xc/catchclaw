package workbench

import "github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"

func delegationModule() module {
	return module{sample: delegation.Sample, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := delegation.Compare(raw)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r}, nil
	}}
}
