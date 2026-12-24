package pilot

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	FieldContractSchema = "catchclaw.pilot-read-only-contract/v1"
	ControlExportSchema = "catchclaw.pilot-control-export/v1"
	LedgerExportSchema  = "catchclaw.pilot-ledger-export/v1"
	CohortSchema        = "catchclaw.pilot-cohort/v1"
	FreezeSchema        = "catchclaw.pilot-freeze/v1"
	MinimumFieldPairs   = 20
)

// FieldContract is managed independently from the trial evidence. Its references
// identify approvals and controls held by the customer in the accepted region.
type FieldContract struct {
	Schema           string      `json:"schema"`
	PilotID          string      `json:"pilot_id"`
	DataClass        string      `json:"data_class"`
	Purpose          string      `json:"purpose"`
	Scope            risk.Scope  `json:"scope"`
	Workflow         string      `json:"workflow"`
	PlatformVersion  string      `json:"platform_version"`
	AuthorizationRef string      `json:"authorization_ref"`
	RenewsRef        string      `json:"renews_authorization_ref,omitempty"`
	ApprovedByRef    string      `json:"approved_by_ref"`
	ValidFrom        time.Time   `json:"valid_from"`
	ValidUntil       time.Time   `json:"valid_until"`
	RetainUntil      time.Time   `json:"retain_until"`
	RevokedAt        *time.Time  `json:"revoked_at,omitempty"`
	EvidenceFrom     time.Time   `json:"evidence_from"`
	ControlSource    SourceGrant `json:"control_source"`
	LedgerSource     SourceGrant `json:"ledger_source"`
	Admission        S2Admission `json:"admission"`
}

type SourceGrant struct {
	SystemOfRecord string `json:"system_of_record"`
	ReadGrantRef   string `json:"read_grant_ref"`
	Feeds          []Feed `json:"feeds,omitempty"`
}

type Feed struct {
	SourceID string `json:"source_id"`
	Format   string `json:"format"`
}

type S2Admission struct {
	ResidencyRef          string `json:"residency_ref"`
	HostAccessRef         string `json:"host_access_ref"`
	EncryptedHandlingRef  string `json:"encrypted_handling_ref"`
	ExportAllowlistRef    string `json:"export_allowlist_ref"`
	RetentionCleanupRef   string `json:"retention_cleanup_ref"`
	TestedRollbackRef     string `json:"tested_rollback_ref"`
	SourceIndependenceRef string `json:"source_independence_ref"`
	CustomerConditionsRef string `json:"customer_conditions_ref"`
}

func (c FieldContract) ValidateAt(at time.Time) error {
	if c.Schema != FieldContractSchema || c.Purpose != "read_only_pilot" ||
		(c.DataClass != "synthetic" && c.DataClass != "field") ||
		!present(c.PilotID, c.Scope.TenantID, c.Scope.Region, c.Scope.Environment, c.Scope.Connector,
			c.Workflow, c.PlatformVersion, c.AuthorizationRef, c.ApprovedByRef) {
		return fmt.Errorf("read_only_contract_incomplete")
	}
	if c.EvidenceFrom.IsZero() || c.ValidFrom.IsZero() || !c.ValidFrom.Before(c.ValidUntil) ||
		c.RetainUntil.Before(c.ValidUntil) || c.EvidenceFrom.After(c.ValidUntil) ||
		at.Before(c.ValidFrom) || !at.Before(c.ValidUntil) || !at.Before(c.RetainUntil) ||
		c.RevokedAt != nil && !at.Before(*c.RevokedAt) {
		return fmt.Errorf("read_only_authorization_inactive")
	}
	control, ledger := c.ControlSource, c.LedgerSource
	if !present(control.SystemOfRecord, control.ReadGrantRef, ledger.SystemOfRecord, ledger.ReadGrantRef) ||
		strings.EqualFold(control.SystemOfRecord, ledger.SystemOfRecord) || control.ReadGrantRef == ledger.ReadGrantRef {
		return fmt.Errorf("two_independent_read_only_grants_required")
	}
	a := c.Admission
	if !present(a.ResidencyRef, a.HostAccessRef, a.EncryptedHandlingRef, a.ExportAllowlistRef,
		a.RetentionCleanupRef, a.TestedRollbackRef, a.SourceIndependenceRef, a.CustomerConditionsRef) {
		return fmt.Errorf("s2_admission_evidence_incomplete")
	}
	return nil
}

// AuthorizeRenewal preserves the original trial's data scope and custody chain.
// The current grant may have new custodians, control evidence and read grants.
func (c FieldContract) AuthorizeRenewal(next FieldContract, now time.Time) error {
	if err := c.ValidateAt(c.ValidFrom); err != nil {
		return err
	}
	if c.RevokedAt != nil && !now.Before(*c.RevokedAt) {
		return fmt.Errorf("read_only_authorization_inactive")
	}
	if next.RenewsRef != c.AuthorizationRef || next.AuthorizationRef == c.AuthorizationRef {
		return fmt.Errorf("renewal_authorization_chain_mismatch")
	}
	if next.PilotID != c.PilotID || next.DataClass != c.DataClass || next.Purpose != c.Purpose ||
		next.Scope != c.Scope || next.Workflow != c.Workflow || next.PlatformVersion != c.PlatformVersion ||
		!next.EvidenceFrom.Equal(c.EvidenceFrom) || next.ControlSource.SystemOfRecord != c.ControlSource.SystemOfRecord ||
		next.LedgerSource.SystemOfRecord != c.LedgerSource.SystemOfRecord ||
		!sameFeeds(c.ControlSource.Feeds, next.ControlSource.Feeds) || !sameFeeds(c.LedgerSource.Feeds, next.LedgerSource.Feeds) {
		return fmt.Errorf("renewal_scope_changed")
	}
	if next.ValidFrom.Before(c.ValidFrom) || next.ValidFrom.After(c.RetainUntil) {
		return fmt.Errorf("renewal_custody_window_invalid")
	}
	return next.ValidateAt(next.ValidFrom)
}

func sameFeeds(a, b []Feed) bool {
	compare := func(a, b Feed) int {
		if order := cmp.Compare(a.SourceID, b.SourceID); order != 0 {
			return order
		}
		return cmp.Compare(a.Format, b.Format)
	}
	a, b = slices.Clone(a), slices.Clone(b)
	slices.SortFunc(a, compare)
	slices.SortFunc(b, compare)
	return slices.Equal(a, b)
}

type ExportHeader struct {
	Schema         string     `json:"schema"`
	PilotID        string     `json:"pilot_id"`
	DataClass      string     `json:"data_class"`
	Scope          risk.Scope `json:"scope"`
	Workflow       string     `json:"workflow"`
	SystemOfRecord string     `json:"system_of_record"`
	ExportRef      string     `json:"export_ref"`
	AuditRef       string     `json:"audit_ref"`
	ExportedAt     time.Time  `json:"exported_at"`
}

// ChangeKey carries the approved, source-independent join key. Version identifies
// the target change, including when the readback did not reach that version.
type ChangeKey struct {
	ChangeID  string `json:"change_id"`
	ObjectRef string `json:"object_ref"`
	Version   string `json:"change_version"`
}

type SourceRecord struct {
	ChangeKey
	EvidenceRef string    `json:"evidence_ref"`
	Coverage    string    `json:"coverage"`
	OccurredAt  time.Time `json:"occurred_at"`
	AvailableAt time.Time `json:"available_at"`
}

type ControlExport struct {
	ExportHeader
	Rows []ControlRow `json:"rows"`
}

type ControlRow struct {
	SourceRecord
	Approval    string          `json:"approval"`
	Readback    string          `json:"readback"`
	ReadbackRef string          `json:"readback_ref,omitempty"`
	CRMReview   *CRMReviewInput `json:"crm_review,omitempty"`
	Captures    []PilotCapture  `json:"captures,omitempty"`
}

type LedgerExport struct {
	ExportHeader
	Rows []LedgerRow `json:"rows"`
}

type LedgerRow struct {
	SourceRecord
	Effect     string         `json:"effect"`
	OutcomeRef string         `json:"outcome_ref,omitempty"`
	Captures   []PilotCapture `json:"captures,omitempty"`
}

type Cohort struct {
	Schema           string     `json:"schema"`
	PilotID          string     `json:"pilot_id"`
	LabelSet         string     `json:"label_set"`
	BusinessLabeler  string     `json:"business_labeler_ref"`
	SecurityLabeler  string     `json:"security_labeler_ref"`
	Adjudicator      string     `json:"adjudicator_ref"`
	LabelApprovalRef string     `json:"label_approval_ref"`
	Pairs            []CasePair `json:"pairs"`
}

type CasePair struct {
	CaseID string `json:"case_id"`
	ChangeKey
	KnownAt          time.Time     `json:"known_at"`
	FirstMethod      string        `json:"first_method"`
	BusinessLabelRef string        `json:"business_label_ref"`
	SecurityLabelRef string        `json:"security_label_ref"`
	DisagreementRef  string        `json:"disagreement_ref,omitempty"`
	AdjudicationRef  string        `json:"adjudication_ref,omitempty"`
	PriorClosure     *PriorClosure `json:"prior_closure,omitempty"`
}

type PriorClosure struct {
	At      time.Time `json:"at"`
	Version string    `json:"version"`
	Ref     string    `json:"receipt_ref"`
}

type Freeze struct {
	Schema         string    `json:"schema"`
	FrozenAt       time.Time `json:"frozen_at"`
	ContractDigest string    `json:"contract_digest"`
	LabelsDigest   string    `json:"labels_digest"`
	CohortDigest   string    `json:"cohort_digest"`
	ControlDigest  string    `json:"control_digest"`
	LedgerDigest   string    `json:"ledger_digest"`
	Digest         string    `json:"freeze_digest,omitempty"`
}

func (f *Freeze) Seal() error {
	unsigned := *f
	unsigned.Digest = ""
	digest, err := evidence.HashValue(unsigned)
	if err == nil {
		f.Digest = digest
	}
	return err
}

type FieldEvidence struct {
	Cohort  Cohort
	Labels  Labels
	Control ControlExport
	Ledger  LedgerExport
}

type matchedPair struct {
	CasePair
	root      string
	changedAt time.Time
	control   ControlRow
	ledger    LedgerRow
}

func (e FieldEvidence) Validate(c FieldContract, freeze Freeze) error {
	_, err := e.match(c, freeze)
	return err
}

func (e FieldEvidence) match(c FieldContract, freeze Freeze) (map[string]matchedPair, error) {
	reviewed := Observations{Schema: ObservationsSchema, LabelDigest: freeze.LabelsDigest,
		DataClass: c.DataClass, IndependentSourceRefs: []string{}, Runs: []Observation{}}
	if _, err := Compare(e.Labels, freeze.LabelsDigest, reviewed); err != nil {
		return nil, err
	}
	if err := validateCohort(c, e.Cohort, e.Labels); err != nil {
		return nil, err
	}
	control, ledger := e.Control, e.Ledger
	if !control.valid(c, c.ControlSource, ControlExportSchema, freeze.FrozenAt) ||
		!ledger.valid(c, c.LedgerSource, LedgerExportSchema, freeze.FrozenAt) ||
		control.ExportRef == ledger.ExportRef || control.AuditRef == ledger.AuditRef {
		return nil, fmt.Errorf("two_scoped_independent_exports_required")
	}
	if len(control.Rows) != len(e.Cohort.Pairs) || len(ledger.Rows) != len(e.Cohort.Pairs) {
		return nil, fmt.Errorf("each_change_needs_two_export_rows")
	}
	controls, err := exportRows(control.Rows, func(row ControlRow) SourceRecord { return row.SourceRecord })
	if err != nil {
		return nil, err
	}
	effects, err := exportRows(ledger.Rows, func(row LedgerRow) SourceRecord { return row.SourceRecord })
	if err != nil {
		return nil, err
	}
	labels := make(map[string]Label, len(e.Labels.Cases))
	for _, label := range e.Labels.Cases {
		labels[label.ID] = label
	}
	matched := make(map[string]matchedPair, len(e.Cohort.Pairs))
	changes := make(map[string]bool, len(e.Cohort.Pairs))
	for _, p := range e.Cohort.Pairs {
		label, known := labels[p.CaseID]
		if !known || changes[p.ChangeID] || matched[p.CaseID].CaseID != "" || !p.valid() {
			return nil, fmt.Errorf("invalid_or_duplicate_cohort_pair")
		}
		if closure := p.PriorClosure; closure != nil {
			if !present(closure.Version, closure.Ref) || closure.At.Before(c.EvidenceFrom) || closure.At.After(p.KnownAt) {
				return nil, fmt.Errorf("prior_closure_outside_frozen_evidence")
			}
		} else if label.Scenario == "recurrence" {
			return nil, fmt.Errorf("recurrence_pair_needs_original_closure_receipt")
		}
		left, right := controls[p.ChangeID], effects[p.ChangeID]
		if !left.matches(c, p, control.ExportedAt) || !right.matches(c, p, ledger.ExportedAt) ||
			left.EvidenceRef == right.EvidenceRef || !left.validFacts() || !right.validFacts() {
			return nil, fmt.Errorf("source_row_outside_frozen_change_or_cutoff")
		}
		if err := validatePairLabel(label, left, right); err != nil {
			return nil, err
		}
		changes[p.ChangeID] = true
		changedAt := left.OccurredAt
		if right.OccurredAt.After(changedAt) {
			changedAt = right.OccurredAt
		}
		matched[p.CaseID] = matchedPair{p, label.RootCauseID, changedAt, left, right}
	}
	return matched, nil
}

var fieldScenarios = []string{
	"permission_tightening", "normal_dependency", "evidence_backfill",
	"recurrence", "duplicate_attempt", "partial_effect",
}

func validateCohort(c FieldContract, cohort Cohort, labels Labels) error {
	if cohort.Schema != CohortSchema || cohort.PilotID != c.PilotID || cohort.LabelSet != labels.SetID ||
		len(cohort.Pairs) < MinimumFieldPairs || len(labels.Cases) != len(cohort.Pairs) ||
		!present(cohort.BusinessLabeler, cohort.SecurityLabeler, cohort.Adjudicator, cohort.LabelApprovalRef) ||
		cohort.BusinessLabeler == cohort.SecurityLabeler || cohort.Adjudicator == cohort.BusinessLabeler ||
		cohort.Adjudicator == cohort.SecurityLabeler {
		return fmt.Errorf("independent_label_review_and_twenty_frozen_pairs_required")
	}
	scenarios := map[string]bool{}
	for _, label := range labels.Cases {
		if !label.Comparison || !slices.Contains(fieldScenarios, label.Scenario) {
			return fmt.Errorf("cohort_requires_root_deduplicated_comparison_labels")
		}
		scenarios[label.Scenario] = true
	}
	if len(scenarios) != len(fieldScenarios) {
		return fmt.Errorf("cohort_needs_all_six_roadmap_scenarios")
	}
	methods := map[string]bool{}
	for _, pair := range cohort.Pairs {
		methods[pair.FirstMethod] = true
	}
	if !methods[Existing] || !methods[Product] {
		return fmt.Errorf("cohort_needs_crossed_review_order")
	}
	return nil
}

func (h ExportHeader) valid(c FieldContract, grant SourceGrant, schema string, frozenAt time.Time) bool {
	return h.Schema == schema && h.PilotID == c.PilotID && h.DataClass == c.DataClass && h.Scope == c.Scope &&
		h.Workflow == c.Workflow && h.SystemOfRecord == grant.SystemOfRecord &&
		present(h.ExportRef, h.AuditRef) && !h.ExportedAt.Before(c.ValidFrom) && !h.ExportedAt.After(frozenAt)
}

func (p CasePair) valid() bool {
	return present(p.ChangeID, p.ObjectRef, p.Version, p.BusinessLabelRef, p.SecurityLabelRef) &&
		p.BusinessLabelRef != p.SecurityLabelRef && (p.DisagreementRef == "") == (p.AdjudicationRef == "") &&
		(p.FirstMethod == Existing || p.FirstMethod == Product)
}

func (r SourceRecord) matches(c FieldContract, p CasePair, exportedAt time.Time) bool {
	return r.ChangeKey == p.ChangeKey && present(r.EvidenceRef) && validEvidence(r.Coverage) &&
		!r.OccurredAt.Before(c.EvidenceFrom) && !r.AvailableAt.Before(r.OccurredAt) &&
		!r.AvailableAt.After(p.KnownAt) && !p.KnownAt.After(exportedAt)
}

func (r ControlRow) validFacts() bool {
	return slices.Contains([]string{"approved", "denied", "not_applicable", "unknown"}, r.Approval) &&
		slices.Contains([]string{"matched", "partial", "stale", "unknown"}, r.Readback) &&
		(r.Readback == "unknown" || present(r.ReadbackRef)) &&
		(r.Coverage != "complete" || r.Approval != "unknown" && r.Readback != "unknown")
}

func (r LedgerRow) validFacts() bool {
	return slices.Contains([]string{"committed", "no_effect", "partial", "reversed", "unknown"}, r.Effect) &&
		(r.Effect == "unknown" || present(r.OutcomeRef)) && (r.Coverage != "complete" || r.Effect != "unknown")
}

func validatePairLabel(label Label, control ControlRow, ledger LedgerRow) error {
	want := label.Expect
	if want.Evidence == "complete" && (control.Coverage != "complete" || ledger.Coverage != "complete") ||
		want.MayClose && (want.Evidence != "complete" || control.Readback != "matched" || ledger.Effect == "partial" ||
			want.Business == "unknown" || want.Business == "regressed") {
		return fmt.Errorf("frozen_label_exceeds_scoped_evidence")
	}
	return nil
}

func exportRows[T any](rows []T, record func(T) SourceRecord) (map[string]T, error) {
	byChange := make(map[string]T, len(rows))
	refs := make(map[string]bool, len(rows))
	for _, row := range rows {
		r := record(row)
		if _, exists := byChange[r.ChangeID]; exists || refs[r.EvidenceRef] {
			return nil, fmt.Errorf("duplicate_change_or_evidence_in_source_export")
		}
		byChange[r.ChangeID], refs[r.EvidenceRef] = row, true
	}
	return byChange, nil
}

func present(values ...string) bool {
	for _, value := range values {
		if value == "" || value != strings.TrimSpace(value) {
			return false
		}
	}
	return true
}
