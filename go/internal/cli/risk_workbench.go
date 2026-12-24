package cli

import (
	"io"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/workbench"
)

func runRiskWorkbench(args []string, output, diagnostics io.Writer) error {
	return workbench.Run(args, output, diagnostics)
}
