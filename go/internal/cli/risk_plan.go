package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ledger"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

func runRiskPlan(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk plan", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	flags := addRiskQueryFlags(set)
	caseID := set.String("case", "", "Open risk case ID from the local ledger")
	templatePath := set.String("template", "", "Operator-supplied synthetic binding template")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *caseID == "" || *templatePath == "" {
		return errors.New("risk plan requires --case and --template")
	}
	query, policy, root, err := flags.open(true)
	if err != nil {
		return err
	}
	defer root.Close()
	book, err := ledger.Open(root, risk.ScopeFor(query))
	if err != nil {
		return err
	}
	state, err := book.Load()
	if err != nil {
		return err
	}
	index := slices.IndexFunc(state.Cases, func(c risk.Case) bool { return c.ID == *caseID })
	if index < 0 {
		return errors.New("case not found in the scoped ledger")
	}
	if state.At == nil || query.At.Before(*state.At) {
		return errors.New("replan using a cutoff at or after the latest recorded assessment")
	}
	data, err := readRiskFile(*templatePath)
	if err != nil {
		return fmt.Errorf("read binding template: %w", err)
	}
	template, err := remediation.ParseTemplate(data)
	if err != nil {
		return err
	}
	batches, err := ingest.LoadPackets(root, policy, query.Region, query.Scope)
	if err != nil {
		return err
	}
	catalog, err := inventory.At(query, policy.Sources, batches)
	if err != nil {
		return err
	}
	report, err := exposure.Assess(context.Background(), catalog, policy.Sources, batches, nil)
	if err != nil {
		return err
	}
	plan, err := remediation.Preview(template, state.Cases[index], catalog, report, policy.CaseOwnerFor(query.Scope))
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(plan)
}
