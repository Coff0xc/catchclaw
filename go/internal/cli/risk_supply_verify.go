package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

func runRiskSupplyVerify(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk supply-verify", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	f := addSupplyFlags(set)
	points := addRiskCheckpoints(set)
	changePath := set.String("change", "", "Local synthetic dependency change record")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *changePath == "" || f.slot.DeploymentID == "" || f.slot.DependencyID == "" || f.advisoryID == "" || points.BeforeAt.IsZero() {
		return errors.New("risk supply-verify requires --change, --deployment, --dependency, --advisory and --before-at")
	}
	q, policy, batches, err := f.load()
	if err != nil {
		return err
	}
	raw, err := readRiskFile(*changePath)
	if err != nil {
		return fmt.Errorf("read supply change: %w", err)
	}
	var change supply.Change
	if err := ingest.DecodeDocument(raw, &change); err != nil {
		return fmt.Errorf("decode supply change: %w", err)
	}
	report, err := supply.Verify(q, *points, change, policy, batches)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}
