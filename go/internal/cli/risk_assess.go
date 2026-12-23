package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

func runRiskAssess(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk assess", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	flags := addRiskQueryFlags(set)
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 {
		return errors.New("unexpected assessment arguments")
	}
	query, policy, batches, err := flags.load()
	if err != nil {
		return err
	}
	snapshot, err := inventory.At(query, policy.Sources, batches)
	if err != nil {
		return err
	}
	report, err := exposure.Assess(context.Background(), snapshot, policy.Sources, batches, nil)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}
