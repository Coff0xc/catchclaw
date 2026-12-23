package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

type supplyFlags struct {
	scope      *riskQueryFlags
	known      string
	maxAge     time.Duration
	advisoryID string
	slot       ingest.SupplySlot
}

func addSupplyFlags(set *flag.FlagSet) *supplyFlags {
	f := &supplyFlags{scope: addRiskQueryFlags(set)}
	set.StringVar(&f.known, "known-at", "", "Source availability cutoff (RFC3339), defaults to --at")
	set.DurationVar(&f.maxAge, "max-age", 24*time.Hour, "Maximum age of a source snapshot")
	set.StringVar(&f.slot.DeploymentID, "deployment", "", "Deployment ID")
	set.StringVar(&f.slot.DependencyID, "dependency", "", "Dependency slot ID")
	set.StringVar(&f.advisoryID, "advisory", "", "Vendor advisory ID")
	return f
}

func (f *supplyFlags) load() (supply.Query, ingest.Policy, []ingest.Batch, error) {
	q, policy, packets, err := loadRiskSnapshot(f.scope, f.known, f.maxAge)
	return supply.Query{Query: q, SupplySlot: f.slot, AdvisoryID: f.advisoryID}, policy, packets, err
}

func runRiskSupply(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk supply", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	f := addSupplyFlags(set)
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 {
		return errors.New("unexpected supply arguments")
	}
	q, policy, batches, err := f.load()
	if err != nil {
		return err
	}
	report, err := supply.Discover(q, policy, batches)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}
