package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/workbench"
)

func runRiskWorkbench(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk workbench", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	dir := set.String("reports", "", "Local directory containing workspace.json and its reports")
	check := set.Bool("check", false, "Print the normalized case workspace as JSON")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *dir == "" || !*check {
		return errors.New("risk workbench requires --reports and --check")
	}
	w, err := workbench.Load(*dir)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(w)
}
