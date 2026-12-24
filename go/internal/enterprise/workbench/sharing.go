package workbench

import "github.com/Coff0xc/catchclaw/go/internal/enterprise/sharing"

func sharingModule() module {
	return module{sample: sharing.Sample, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := sharing.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r}, nil
	}}
}
