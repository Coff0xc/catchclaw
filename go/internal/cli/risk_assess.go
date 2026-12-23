package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ledger"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

func runRiskAssess(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk assess", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	flags := addRiskQueryFlags(set)
	record := set.Bool("record", false, "Record findings in the scoped local case ledger")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 {
		return errors.New("unexpected assessment arguments")
	}
	query, policy, root, err := flags.open(true)
	if err != nil {
		return err
	}
	defer root.Close()
	var book *ledger.Ledger
	var prior ledger.State
	if *record {
		book, err = ledger.Open(root, risk.ScopeFor(query))
		if err != nil {
			return err
		}
		prior, err = book.Load()
		if err != nil {
			return err
		}
	}
	batches, err := ingest.LoadPackets(root, policy, query.Region, query.Scope)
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
	if !*record {
		return json.NewEncoder(output).Encode(report)
	}
	cases, err := risk.Reconcile(prior.Scope, snapshot, report, policy.CaseOwnerFor(query.Scope), prior.Cases)
	if err != nil {
		return err
	}
	committed, err := book.Commit(prior, query.At, cases)
	if err != nil {
		return err
	}
	if err := book.SaveSnapshot(committed); err != nil {
		fmt.Fprintln(diagnostics, "case events committed; derived snapshot unavailable")
	}
	return json.NewEncoder(output).Encode(committed)
}
