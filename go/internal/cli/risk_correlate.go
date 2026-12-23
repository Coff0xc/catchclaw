package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

func runRiskCorrelate(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk correlate", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	flags := addRiskQueryFlags(set)
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 {
		return errors.New("unexpected activity correlation arguments")
	}
	query, policy, batches, err := flags.load()
	if err != nil {
		return err
	}
	catalog, err := inventory.At(query, policy.Sources, batches)
	if err != nil {
		return err
	}
	config, err := exposure.Assess(context.Background(), catalog, policy.Sources, batches, nil)
	if err != nil {
		return err
	}
	report, err := verification.Correlate(catalog, config, policy.Sources, batches)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}
