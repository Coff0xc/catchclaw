package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

func runRiskBehavior(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk behavior", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	flags := addRiskQueryFlags(set)
	task := set.String("task", "", "Root task instance ID")
	known := set.String("known-at", "", "Source collection cutoff (RFC3339), defaults to --at")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *task == "" {
		return errors.New("risk behavior requires --task and scope flags")
	}
	var knownAt time.Time
	if *known != "" {
		var err error
		knownAt, err = time.Parse(time.RFC3339, *known)
		if err != nil {
			return fmt.Errorf("parse source collection cutoff: %w", err)
		}
	}
	query, policy, packets, err := flags.load()
	if err != nil {
		return err
	}
	report, err := verification.AnalyzeBehavior(context.Background(), query, knownAt, *task, policy, packets)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}
