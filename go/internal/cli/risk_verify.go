package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"reflect"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ledger"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

func runRiskVerify(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk verify", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	flags := addRiskQueryFlags(set)
	planPath := set.String("plan", "", "Archived change plan from risk plan")
	changePath := set.String("change", "", "Operator-supplied synthetic change receipt")
	closeCase := set.Bool("close", false, "Close a fully verified case using the scoped operator-policy reviewer")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *planPath == "" || *changePath == "" {
		return errors.New("risk verify requires --plan and --change")
	}
	query, policy, root, err := flags.open(true)
	if err != nil {
		return err
	}
	defer root.Close()
	var reviewer string
	if *closeCase {
		reviewer = policy.ReviewerFor(query.Scope)
		if reviewer == "" {
			return errors.New("closing requires a reviewer in the operator policy for this scope")
		}
	}
	var plan remediation.Plan
	if err := readRiskDocument(*planPath, &plan); err != nil {
		return fmt.Errorf("read change plan: %w", err)
	}
	var change verification.ChangeReceipt
	if err := readRiskDocument(*changePath, &change); err != nil {
		return fmt.Errorf("read change receipt: %w", err)
	}
	if plan.Scope != risk.ScopeFor(query) || change.Scope != plan.Scope {
		return errors.New("change plan and receipt must match the authorized scope")
	}
	book, err := ledger.Open(root, plan.Scope)
	if err != nil {
		return err
	}
	state, history, err := book.History(plan.CaseID)
	if err != nil {
		return err
	}
	current := slices.IndexFunc(state.Cases, func(c risk.Case) bool { return c.ID == plan.CaseID })
	baseline := slices.IndexFunc(history, func(event ledger.CaseEvent) bool { return event.Seq == plan.CaseRevision })
	if current < 0 || baseline < 0 || state.At == nil || query.At.Before(*state.At) || plan.At.Before(history[baseline].At) ||
		history[baseline].After.RoundNumber() != state.Cases[current].RoundNumber() {
		return errors.New("change plan and cutoff must match the current case round and its recorded baseline")
	}
	batches, err := ingest.LoadPackets(root, policy, query.Region, query.Scope)
	if err != nil {
		return err
	}
	if *closeCase && slices.ContainsFunc(batches, func(batch ingest.Batch) bool {
		switch batch.Run.Format {
		case ingest.DirectorySchema, ingest.TasksSchema, ingest.PermissionsSchema:
			return !ingest.VisibleAt(batch.Run, query.At)
		default:
			return false
		}
	}) {
		return errors.New("closing requires a cutoff that includes newer imported configuration evidence")
	}
	record, err := evaluateRiskVerification(plan, change, history[baseline].After, state.Cases[current], query, policy, batches)
	if err != nil {
		return err
	}
	if record.Decision != "ready_to_close" {
		reviewer = ""
	}
	next, err := book.RecordVerification(state, record, reviewer)
	if err != nil {
		return err
	}
	if err := book.SaveSnapshot(next); err != nil {
		fmt.Fprintln(diagnostics, "verification event committed; derived snapshot unavailable")
	}
	return json.NewEncoder(output).Encode(record)
}

func evaluateRiskVerification(plan remediation.Plan, change verification.ChangeReceipt, baseline, current risk.Case, query inventory.Query,
	policy ingest.Policy, batches []ingest.Batch) (verification.Record, error) {
	if err := reproducePlan(plan, baseline, query, policy, batches); err != nil {
		return verification.Record{}, err
	}
	catalog, err := inventory.At(query, policy.Sources, batches)
	if err != nil {
		return verification.Record{}, err
	}
	config, err := exposure.Assess(context.Background(), catalog, policy.Sources, batches, nil)
	if err != nil {
		return verification.Record{}, err
	}
	activity, err := verification.Correlate(catalog, config, policy.Sources, batches)
	if err != nil {
		return verification.Record{}, err
	}
	return verification.Evaluate(plan, change, current, catalog, config, activity, batches)
}

func readRiskDocument(path string, target any) error {
	data, err := readRiskFile(path)
	if err != nil {
		return err
	}
	return ingest.DecodeDocument(data, target)
}

func reproducePlan(plan remediation.Plan, baseline risk.Case, query inventory.Query, policy ingest.Policy, batches []ingest.Batch) error {
	query.At = plan.At
	catalog, err := inventory.At(query, policy.Sources, batches)
	if err != nil {
		return err
	}
	config, err := exposure.Assess(context.Background(), catalog, policy.Sources, batches, nil)
	if err != nil {
		return err
	}
	reproduced, err := remediation.Preview(plan.Template, baseline, catalog, config, baseline.OwnerRef)
	if err != nil {
		return fmt.Errorf("recompute change plan: %w", err)
	}
	if !reflect.DeepEqual(plan, reproduced) {
		return errors.New("change plan differs from the recorded baseline and locally recomputed checks")
	}
	return nil
}
