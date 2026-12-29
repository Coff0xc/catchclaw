package pilot

import (
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

const (
	MeasurementsSchema = "catchclaw.pilot-field-measurements/v1"
	WatchSchema        = "catchclaw.pilot-field-watch/v1"
	FieldReportSchema  = "catchclaw.pilot-field-report/v1"
)

type FieldMeasurements struct {
	Schema                  string     `json:"schema"`
	FreezeDigest            string     `json:"freeze_digest"`
	ExistingProcessRevision string     `json:"existing_process_revision"`
	CatchClawBuildRef       string     `json:"catchclaw_build_ref"`
	Onboarding              Cost       `json:"onboarding"`
	Upkeep                  Cost       `json:"upkeep"`
	Runs                    []FieldRun `json:"runs"`
}

type Cost struct {
	PersonMinutes *uint64 `json:"person_minutes"`
	EvidenceRef   string  `json:"evidence_ref"`
}

type FieldRun struct {
	Observation
	ReviewerRef string `json:"reviewer_ref"`
	ReceiptRef  string `json:"receipt_ref"`
}

type FieldReport struct {
	Schema                  string         `json:"schema"`
	PilotID                 string         `json:"pilot_id"`
	Scope                   risk.Scope     `json:"scope"`
	Workflow                string         `json:"workflow"`
	PlatformVersion         string         `json:"platform_version"`
	FreezeDigest            string         `json:"freeze_digest"`
	AuthorizationRef        string         `json:"authorization_ref"`
	ExistingProcessRevision string         `json:"existing_process_revision"`
	CatchClawBuildRef       string         `json:"catchclaw_build_ref"`
	EvaluatedAt             time.Time      `json:"evaluated_at"`
	Status                  string         `json:"status"`
	Comparison              Report         `json:"comparison"`
	Work                    []PairAudit    `json:"paired_audit"`
	OperatingCosts          OperatingCosts `json:"operating_costs"`
	FollowUps               []WatchResult  `json:"follow_ups"`
}

type PairAudit struct {
	CasePair
	RootCauseID        string `json:"root_cause_id"`
	ControlEvidenceRef string `json:"control_evidence_ref"`
	LedgerEvidenceRef  string `json:"ledger_evidence_ref"`
	ExistingReceiptRef string `json:"existing_receipt_ref,omitempty"`
	ExistingReviewer   string `json:"existing_reviewer_ref,omitempty"`
	ProductReceiptRef  string `json:"catchclaw_receipt_ref,omitempty"`
	ProductReviewer    string `json:"catchclaw_reviewer_ref,omitempty"`
}

type OperatingCosts struct {
	Onboarding    Cost     `json:"onboarding"`
	Upkeep        Cost     `json:"upkeep"`
	MeasuredPairs int      `json:"measured_pairs"`
	GrossSaved    float64  `json:"paired_person_minutes_saved"`
	NetSaved      *float64 `json:"net_person_minutes_saved,omitempty"`
}

// CompareField reuses the paired metrics and quality checks. Its extra checks
// bind those observations to the authorized, frozen inputs and actual closures.
// Its caller must first resolve the currently active authorization and any
// renewal chain, bind authorizationRef to that grant, validate c at the
// original freeze time, and verify the supplied material and Freeze against
// the bounded original documents and their recomputed digests. A valid
// renewal may extend authorization beyond the original contract's expiry.
// The pilot-report field CLI performs these prerequisite checks before calling.
func (e FieldEvidence) CompareField(c FieldContract, authorizationRef string, frozen Freeze,
	measurements FieldMeasurements, watch FieldWatch, now time.Time) (FieldReport, error) {
	matched, err := e.match(c, frozen)
	if err != nil {
		return FieldReport{}, err
	}
	if measurements.Schema != MeasurementsSchema || measurements.FreezeDigest != frozen.Digest || measurements.Runs == nil ||
		!present(measurements.ExistingProcessRevision, measurements.CatchClawBuildRef) ||
		!measurements.Onboarding.valid() || !measurements.Upkeep.valid() ||
		watch.Schema != WatchSchema || watch.FreezeDigest != frozen.Digest || watch.Roots == nil {
		return FieldReport{}, fmt.Errorf("measurements_and_watch_must_reference_frozen_inputs")
	}
	runs := make([]Observation, 0, len(measurements.Runs))
	receipts := make(map[string]map[string]FieldRun, len(matched))
	receiptRefs := make(map[string]bool, len(measurements.Runs))
	for _, run := range measurements.Runs {
		pair, known := matched[run.CaseID]
		if !known || !run.valid(pair, frozen.FrozenAt, now) ||
			receiptRefs[run.ReceiptRef] || receipts[run.CaseID][run.Method].ReceiptRef != "" {
			return FieldReport{}, fmt.Errorf("observation_missing_independent_receipt_or_outside_frozen_pair")
		}
		if run.Method == Product && (c.DataClass == "field" || pair.control.CRMReview != nil) {
			receipt, err := e.crmReceipt(c, frozen, pair)
			if err != nil {
				return FieldReport{}, err
			}
			if !receipt.Observation.matches(run) || receipt.RecordedChange != nil && run.ReviewerRef == receipt.RecordedChange.ExecutorRef {
				return FieldReport{}, fmt.Errorf("product_observation_does_not_match_independent_receipt")
			}
		}
		if receipts[run.CaseID] == nil {
			receipts[run.CaseID] = make(map[string]FieldRun, 2)
		}
		receipts[run.CaseID][run.Method], receiptRefs[run.ReceiptRef] = run, true
		runs = append(runs, run.Observation)
	}
	audit, closed, err := e.auditPairs(matched, receipts)
	if err != nil {
		return FieldReport{}, err
	}
	followUps, recurrence, err := watch.measure(closed, now)
	if err != nil {
		return FieldReport{}, err
	}
	input := Observations{Schema: ObservationsSchema, LabelDigest: frozen.LabelsDigest, DataClass: c.DataClass,
		IndependentLabelRef: e.Cohort.LabelApprovalRef, AuthorizationRef: authorizationRef,
		IndependentSourceRefs:   []string{c.ControlSource.SystemOfRecord, c.LedgerSource.SystemOfRecord},
		OnboardingPersonMinutes: measurements.Onboarding.PersonMinutes, UpkeepPersonMinutes: measurements.Upkeep.PersonMinutes,
		Runs: runs}
	comparison, err := Compare(e.Labels, frozen.LabelsDigest, input)
	if err != nil {
		return FieldReport{}, err
	}
	comparison.Recurrence = recurrence
	for _, row := range comparison.Cases {
		obs := row.Product
		if obs != nil && row.Expected.Evidence == "complete" && obs.Evidence != "complete" &&
			(obs.closeSignal() || obs.Decision == "satisfied") {
			comparison.Product.EvidenceFalseClearances++
		}
	}
	// The scoped source, frozen pair, independent native receipt and closure
	// checks above establish the field workflow's separate acceptance boundary.
	// Recalculate its requirements after applying the validated watch results.
	comparison.FieldOpenRequirements = fieldRequirements(comparison, input)
	costs := trialCosts(comparison, measurements)
	if costs.NetSaved != nil && *costs.NetSaved <= 0 {
		comparison.FieldOpenRequirements = append(comparison.FieldOpenRequirements, "operating_cost_offsets_savings")
	}
	status := "pending"
	switch {
	case c.DataClass == "synthetic":
		status = "synthetic"
	case len(comparison.FieldOpenRequirements) == 0:
		status = "ready_for_independent_review"
	}
	return FieldReport{Schema: FieldReportSchema, PilotID: c.PilotID, Scope: c.Scope, Workflow: c.Workflow,
		PlatformVersion: c.PlatformVersion, FreezeDigest: frozen.Digest, AuthorizationRef: authorizationRef,
		ExistingProcessRevision: measurements.ExistingProcessRevision,
		CatchClawBuildRef:       measurements.CatchClawBuildRef, EvaluatedAt: now.UTC(), Status: status,
		Comparison: comparison, Work: audit, OperatingCosts: costs, FollowUps: followUps}, nil
}

func (c Cost) valid() bool {
	return c.PersonMinutes == nil && c.EvidenceRef == "" || c.PersonMinutes != nil && present(c.EvidenceRef)
}

func (r FieldRun) valid(pair matchedPair, frozenAt, now time.Time) bool {
	return (r.Method == Existing || r.Method == Product) && present(r.ReviewerRef, r.ReceiptRef) &&
		r.ConfirmedAt != nil && !r.ConfirmedAt.Before(frozenAt) && !r.ConfirmedAt.After(now) &&
		(r.ReviewFinishedAt == nil && !r.Closed && present(r.WaitingSource) ||
			r.ReviewFinishedAt != nil && !r.ReviewFinishedAt.After(now)) &&
		slices.Contains(r.EvidenceRefs, pair.control.EvidenceRef) && slices.Contains(r.EvidenceRefs, pair.ledger.EvidenceRef)
}

func (e FieldEvidence) auditPairs(matched map[string]matchedPair, receipts map[string]map[string]FieldRun) ([]PairAudit, map[string]closedRoot, error) {
	audit := make([]PairAudit, 0, len(e.Cohort.Pairs))
	closed := make(map[string]closedRoot)
	for _, p := range e.Cohort.Pairs {
		pair, arms := matched[p.CaseID], receipts[p.CaseID]
		existing, product := arms[Existing], arms[Product]
		if existing.ConfirmedAt != nil && product.ConfirmedAt != nil {
			second := Existing
			if p.FirstMethod == Existing {
				second = Product
			}
			if existing.ReviewerRef == product.ReviewerRef || arms[p.FirstMethod].ConfirmedAt.After(*arms[second].ConfirmedAt) {
				return nil, nil, fmt.Errorf("paired_reviews_share_reviewer_or_violate_frozen_order")
			}
		}
		if original := pair.PriorClosure; original != nil {
			closed[pair.root] = closedRoot{version: original.Version, original: original}
		} else if existing.Closed || product.Closed {
			// A newly closed root cannot have closed before an arm that
			// records the actual closure received the confirmed case.
			// Both arms may record it. Use their earliest receipt time.
			var firstConfirmedAt time.Time
			if existing.Closed {
				firstConfirmedAt = *existing.ConfirmedAt
			}
			if product.Closed && (firstConfirmedAt.IsZero() || product.ConfirmedAt.Before(firstConfirmedAt)) {
				firstConfirmedAt = *product.ConfirmedAt
			}
			closed[pair.root] = closedRoot{version: pair.Version, earliestAt: firstConfirmedAt}
		}
		audit = append(audit, PairAudit{p, pair.root, pair.control.EvidenceRef, pair.ledger.EvidenceRef,
			existing.ReceiptRef, existing.ReviewerRef, product.ReceiptRef, product.ReviewerRef})
	}
	return audit, closed, nil
}

func trialCosts(report Report, measurements FieldMeasurements) OperatingCosts {
	costs := OperatingCosts{Onboarding: measurements.Onboarding, Upkeep: measurements.Upkeep,
		MeasuredPairs: report.Investigation.Pairs}
	for _, row := range report.Cases {
		a, b := row.Existing, row.Product
		if a != nil && b != nil && a.ReviewFinishedAt != nil && b.ReviewFinishedAt != nil &&
			a.PersonMinutes != nil && b.PersonMinutes != nil {
			costs.GrossSaved += float64(*a.PersonMinutes) - float64(*b.PersonMinutes)
		}
	}
	if costs.MeasuredPairs > 0 && costs.Onboarding.PersonMinutes != nil && costs.Upkeep.PersonMinutes != nil {
		net := costs.GrossSaved - float64(*costs.Onboarding.PersonMinutes) - float64(*costs.Upkeep.PersonMinutes)
		costs.NetSaved = &net
	}
	return costs
}
