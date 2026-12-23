package pilot

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	FieldReceiptSchema = "catchclaw.pilot-field-receipt/v1"
	CRMReceiptRule     = "crm-binding-readback-v1"
)

type CRMReviewInput struct {
	Template     remediation.Template `json:"binding_template"`
	BaselineAt   time.Time            `json:"baseline_at"`
	VerifyAt     time.Time            `json:"verify_at"`
	OwnerRef     string               `json:"owner_ref"`
	ProbeObjects []string             `json:"probe_objects"`
	Change       ObservedCRMChange    `json:"recorded_change"`
}

type ObservedCRMChange struct {
	ExecutedAt  time.Time        `json:"executed_at"`
	ExecutorRef string           `json:"executor_ref"`
	ReceiptRef  string           `json:"change_receipt_ref"`
	ApprovalRef string           `json:"approval_ref"`
	Bindings    []AppliedBinding `json:"applied_bindings"`
}

type AppliedBinding struct {
	DeploymentID string `json:"deployment_id"`
	From         string `json:"from"`
	To           string `json:"to"`
}

// FieldReceipt contains the portable result. The CLI records the build and the
// active authorization alongside it, leaving the result digest reproducible.
type FieldReceipt struct {
	Schema          string               `json:"schema"`
	Rule            string               `json:"rule_revision"`
	DataClass       string               `json:"data_class"`
	PilotID         string               `json:"pilot_id"`
	Scope           risk.Scope           `json:"scope"`
	Workflow        string               `json:"workflow"`
	PlatformVersion string               `json:"platform_version"`
	FreezeDigest    string               `json:"freeze_digest"`
	RootCauseID     string               `json:"root_cause_id"`
	Change          ChangeKey            `json:"change"`
	KnownAt         time.Time            `json:"known_at"`
	ControlAuditRef string               `json:"control_audit_ref"`
	LedgerAuditRef  string               `json:"ledger_audit_ref"`
	RecordedChange  *ObservedCRMChange   `json:"recorded_change,omitempty"`
	Sources         []ReceiptSource      `json:"sources"`
	Result          *verification.Record `json:"verification,omitempty"`
	Observation     ReceiptObservation   `json:"observation"`
}

type ReceiptObservation struct {
	CaseID           string   `json:"case_id"`
	Method           string   `json:"method"`
	Decision         string   `json:"decision"`
	Evidence         string   `json:"evidence"`
	Business         string   `json:"business"`
	CloseRecommended bool     `json:"close_recommended"`
	EvidenceRefs     []string `json:"evidence_refs"`
	ReasonCodes      []string `json:"reason_codes"`
	ReceiptRef       string   `json:"receipt_ref,omitempty"`
}

func (e FieldEvidence) CRMReceipt(c FieldContract, frozen Freeze, caseID string) (FieldReceipt, error) {
	pairs, err := e.match(c, frozen)
	if err != nil {
		return FieldReceipt{}, err
	}
	pair, ok := pairs[caseID]
	if !ok {
		return FieldReceipt{}, fmt.Errorf("case_outside_frozen_cohort")
	}
	return e.crmReceipt(c, frozen, pair)
}

func (e FieldEvidence) crmReceipt(c FieldContract, frozen Freeze, pair matchedPair) (FieldReceipt, error) {
	set, err := receiptSources(c)
	if err != nil {
		return FieldReceipt{}, err
	}
	receipt := FieldReceipt{Schema: FieldReceiptSchema, Rule: CRMReceiptRule, DataClass: c.DataClass, PilotID: c.PilotID,
		Scope: c.Scope, Workflow: c.Workflow, PlatformVersion: c.PlatformVersion,
		FreezeDigest: frozen.Digest, RootCauseID: pair.root, Change: pair.ChangeKey, KnownAt: pair.KnownAt.UTC(),
		ControlAuditRef: e.Control.AuditRef, LedgerAuditRef: e.Ledger.AuditRef, Sources: []ReceiptSource{},
		Observation: ReceiptObservation{CaseID: pair.CaseID, Method: Product, Decision: "needs_evidence",
			Evidence: "incomplete", Business: "unknown", EvidenceRefs: []string{pair.control.EvidenceRef, pair.ledger.EvidenceRef}}}
	input := pair.control.CRMReview
	if input == nil {
		receipt.Observation.ReasonCodes = []string{"crm_review_material_missing"}
		return receipt.sealed()
	}
	if !input.valid(c, pair) {
		return FieldReceipt{}, fmt.Errorf("crm_review_outside_frozen_change_or_time")
	}
	receipt.RecordedChange = &input.Change
	batches, err := normalizeReceiptCaptures(c, pair, set)
	if err != nil {
		return FieldReceipt{}, err
	}
	receipt.Sources = batches.sources
	query := inventory.Query{TenantID: c.Scope.TenantID, Region: c.Scope.Region,
		Scope: ingest.Scope{Environment: c.Scope.Environment, Connector: c.Scope.Connector}, At: input.BaselineAt}
	ctx := context.Background()
	catalog, config, err := verification.AssessSnapshot(ctx, query, set.policy.Sources, batches.baseline)
	if err != nil {
		return FieldReceipt{}, err
	}
	baseline, plan, reason, err := crmBaseline(c.Scope, *input, catalog, config)
	if err != nil {
		return FieldReceipt{}, err
	}
	if reason != "" {
		receipt.Observation.ReasonCodes = []string{reason}
		return receipt.sealed()
	}
	// PlanRef links the recomputed plan after comparing the customer's recorded
	// actions. The independent approval and execution references stay in the receipt.
	change := verification.ChangeReceipt{Schema: "catchclaw.change-receipt/v1", Scope: c.Scope, PlanRef: plan.ID,
		ChangeID: pair.ChangeID, EffectiveRevision: pair.Version, ExecutedAt: input.Change.ExecutedAt, ExecutorRef: input.Change.ExecutorRef}
	query.At = input.VerifyAt
	result, err := verification.EvaluateSnapshot(ctx, plan, change, baseline, query, set.policy.Sources, batches.visible)
	if err != nil {
		return FieldReceipt{}, err
	}
	if err := result.Validate(); err != nil {
		return FieldReceipt{}, err
	}
	receipt.Result = &result
	receipt.Observation.apply(result, pair.control, pair.ledger)
	if slices.ContainsFunc(batches.sources, func(source ReceiptSource) bool {
		return source.Coverage != "complete" || source.Mode != "full" ||
			(source.Format == ingest.ToolCallsSchema && source.Sampling != "all")
	}) {
		receipt.Observation.hold("crm_capture_coverage_incomplete")
	}
	if slices.ContainsFunc(batches.visible, func(batch ingest.Batch) bool {
		switch batch.Run.Format {
		case ingest.DirectorySchema, ingest.TasksSchema, ingest.PermissionsSchema:
			return !ingest.VisibleAt(batch.Run, input.VerifyAt)
		default:
			return false
		}
	}) {
		receipt.Observation.hold("crm_newer_configuration_known")
	}
	return receipt.sealed()
}

func (r CRMReviewInput) valid(c FieldContract, pair matchedPair) bool {
	return r.Template.Scope == c.Scope && r.Template.Resource == pair.ObjectRef &&
		present(r.OwnerRef, r.Change.ExecutorRef, r.Change.ApprovalRef, r.Change.ReceiptRef) &&
		len(r.ProbeObjects) > 0 && present(r.ProbeObjects...) && len(r.Change.Bindings) > 0 &&
		!r.BaselineAt.Before(c.EvidenceFrom) && r.BaselineAt.Before(r.Change.ExecutedAt) &&
		r.Change.ExecutedAt.Before(r.Template.ReviewExpiresAt) && !r.Change.ExecutedAt.After(r.VerifyAt) &&
		!r.VerifyAt.After(pair.KnownAt) && pair.Version != r.Template.ExpectedEffectiveRevision
}

func crmBaseline(scope risk.Scope, input CRMReviewInput, catalog inventory.Snapshot,
	config exposure.Report) (risk.Case, remediation.Plan, string, error) {
	cases, err := risk.Reconcile(scope, catalog, config, input.OwnerRef, nil)
	if err != nil {
		return risk.Case{}, remediation.Plan{}, "", err
	}
	action, err := risk.ActionRef(scope, input.Template.Resource, "update")
	if err != nil {
		return risk.Case{}, remediation.Plan{}, "", err
	}
	index := slices.IndexFunc(cases, func(c risk.Case) bool {
		return c.ActionRef == action && c.Cause == "outside_approved_tasks"
	})
	if index < 0 {
		return risk.Case{}, remediation.Plan{}, "crm_baseline_case_unproven", nil
	}
	baseline := cases[index]
	baseline.Revision = 1 // Reproduced offline baseline, independent of the customer's case ledger.
	plan, err := remediation.Preview(input.Template, baseline, catalog, config, input.OwnerRef)
	if err != nil {
		return baseline, remediation.Plan{}, "crm_baseline_plan_unproven", nil
	}
	if !matchesAppliedBindings(plan, input.Change.Bindings) {
		return baseline, plan, "crm_applied_bindings_mismatch", nil
	}
	return baseline, plan, "", nil
}

func matchesAppliedBindings(plan remediation.Plan, applied []AppliedBinding) bool {
	index := slices.IndexFunc(plan.Alternatives, func(a remediation.Alternative) bool {
		return a.Strategy == "split_by_task" && a.Status == "ready_for_review"
	})
	if index < 0 {
		return false
	}
	var expected []AppliedBinding
	for _, item := range plan.Alternatives[index].BindingChanges {
		expected = append(expected, AppliedBinding{item.DeploymentID, item.From, item.To})
	}
	order := func(a, b AppliedBinding) int { return cmp.Compare(a.DeploymentID, b.DeploymentID) }
	actual := slices.Clone(applied)
	slices.SortFunc(expected, order)
	slices.SortFunc(actual, order)
	return slices.Equal(expected, actual)
}

func (r FieldReceipt) sealed() (FieldReceipt, error) {
	slices.Sort(r.Observation.ReasonCodes)
	r.Observation.ReasonCodes = slices.Compact(r.Observation.ReasonCodes)
	digest, err := evidence.HashValue(r)
	r.Observation.ReceiptRef = digest
	return r, err
}

func (o *ReceiptObservation) apply(record verification.Record, control ControlRow, ledger LedgerRow) {
	o.Decision, o.Evidence = record.Decision, "complete"
	businessKnown, regression := false, false
	for _, deployment := range record.Readback {
		o.addClaim(deployment.Claim)
	}
	for _, probe := range record.Probes {
		o.addClaim(probe.Claim)
		if probe.Expected == "allow" {
			businessKnown = businessKnown || probe.State == "passed"
			regression = regression || probe.State == "failed"
		}
	}
	switch {
	case regression:
		o.Business = "regressed"
	case businessKnown && o.Evidence == "complete":
		o.Business = "preserved"
	}
	if control.Coverage != "complete" || ledger.Coverage != "complete" || control.Readback != "matched" ||
		ledger.Effect == "unknown" || ledger.Effect == "partial" {
		o.hold("crm_paired_source_evidence_unresolved")
		if control.Coverage == "conflicting" || ledger.Coverage == "conflicting" {
			o.Evidence = "conflicting"
		}
	}
	o.CloseRecommended = o.Decision == "ready_to_close"
}

func (o *ReceiptObservation) hold(reason string) {
	if o.Evidence == "complete" {
		o.Evidence = "incomplete"
	}
	if o.Decision == "ready_to_close" {
		o.Decision = "needs_evidence"
	}
	o.CloseRecommended = false
	o.ReasonCodes = append(o.ReasonCodes, reason)
}

func (o *ReceiptObservation) addClaim(claim verification.Claim) {
	if claim.State != "passed" && claim.State != "failed" {
		o.Evidence = "incomplete"
	}
	o.ReasonCodes = append(o.ReasonCodes, claim.Reason)
}

func (o ReceiptObservation) matches(run FieldRun) bool {
	return o.ReceiptRef == run.ReceiptRef && o.Decision == run.Decision && o.Evidence == run.Evidence &&
		o.Business == run.Business && o.CloseRecommended == run.CloseRecommended &&
		slices.Equal(o.ReasonCodes, run.ReasonCodes) && slices.Equal(o.EvidenceRefs, run.EvidenceRefs)
}
