package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ledger"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func runRiskPlanCheck(flags *riskQueryFlags, planPath, changePath, bindingPath string, output io.Writer) error {
	q, policy, root, err := flags.open(true)
	if err != nil {
		return err
	}
	defer root.Close()
	var plan remediation.Plan
	var change verification.ChangeReceipt
	if err := readPlanArtifact(planPath, &plan); err != nil {
		return err
	}
	if err := readPlanArtifact(changePath, &change); err != nil {
		return err
	}
	if plan.Scope != risk.ScopeFor(q) || change.Schema != "catchclaw.change-receipt/v1" || change.Scope != plan.Scope || change.PlanRef != plan.ID {
		return errors.New("change receipt must reference the original scoped plan")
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
	baseline := slices.IndexFunc(history, func(e ledger.CaseEvent) bool { return e.Seq == plan.CaseRevision })
	if current < 0 || baseline < 0 || state.At == nil || q.At.Before(*state.At) || plan.At.Before(history[baseline].At) ||
		state.Cases[current].RoundNumber() != history[baseline].After.RoundNumber() {
		return errors.New("binding check requires the archived plan's recorded case revision and current round")
	}
	if review := state.Cases[current].Verification; review != nil && review.PlanRef != plan.ID {
		return errors.New("current review concerns another proposal")
	}
	raw, err := readRiskFile(bindingPath)
	if err != nil {
		return err
	}
	batches, err := ingest.LoadPackets(root, policy, q.Region, q.Scope)
	if err != nil {
		return err
	}
	anchor := remediation.ChangeAnchor{
		PlanRef: change.PlanRef, ChangeID: change.ChangeID, EffectiveRevision: change.EffectiveRevision,
		ExecutedAt: change.ExecutedAt, ExecutorRef: change.ExecutorRef,
	}
	result, err := remediation.CheckBindings(context.Background(), plan, history[baseline].After, q, policy, batches, anchor, raw)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(result)
}

// Require the exact archived field names, including nested checks. A second
// spelling of a field must not replace a recorded value during JSON decoding.
func readPlanArtifact(path string, target any) error {
	raw, err := readRiskFile(path)
	if err != nil {
		return err
	}
	if !utf8.Valid(raw) || ingest.DecodeDocument(raw, target) != nil {
		return errors.New("expected an archived plan or synthetic change receipt")
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(target)
	if err != nil || typedErr != nil || wire != typed {
		return errors.New("expected exact archived fields and canonical timestamps")
	}
	return nil
}
