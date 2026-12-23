package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

type perimeterFlags struct {
	scope    *riskQueryFlags
	known    string
	endpoint string
	maxAge   time.Duration
}

func addPerimeterFlags(set *flag.FlagSet) *perimeterFlags {
	f := &perimeterFlags{scope: addRiskQueryFlags(set)}
	set.StringVar(&f.known, "known-at", "", "Source availability cutoff (RFC3339), defaults to --at")
	set.StringVar(&f.endpoint, "endpoint", "", "Assess one registered endpoint ID")
	set.DurationVar(&f.maxAge, "max-age", 24*time.Hour, "Maximum age of a source snapshot")
	return f
}

func (f *perimeterFlags) load() (perimeter.Query, ingest.Policy, []ingest.Batch, error) {
	var q perimeter.Query
	q.Endpoint, q.MaxAge = f.endpoint, f.maxAge
	if f.known != "" {
		known, err := time.Parse(time.RFC3339, f.known)
		if err != nil {
			return q, ingest.Policy{}, nil, fmt.Errorf("parse --known-at: %w", err)
		}
		q.KnownAt = known
	}
	query, policy, root, err := f.scope.open(true)
	q.Query = query
	if err != nil {
		return q, policy, nil, err
	}
	defer root.Close()
	packets, err := ingest.LoadPacketsAudited(root, policy, query.Region, query.Scope)
	return q, policy, packets, err
}

func runRiskPerimeter(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk perimeter", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	f := addPerimeterFlags(set)
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 {
		return errors.New("unexpected perimeter arguments")
	}
	q, policy, batches, err := f.load()
	if err != nil {
		return err
	}
	report, err := perimeter.Discover(q, policy, batches)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}
