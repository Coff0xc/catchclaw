// Package crmreview replays a self-contained synthetic CRM permission change.
// It models the CLI's assessment, plan, verification and subsequent assessment
// in memory. No import directory, ledger, connector or production grant is used.
package crmreview

import (
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

const (
	InputSchema   = "catchclaw.crm-review-input/v1"
	Schema        = "catchclaw.crm-review/v1"
	MaxInputBytes = 1 << 20
	maxExports    = 24
	maxRecords    = 256
)

// Export keeps the native export and its local availability time separate.
// Neither a late arrival nor a future observation can justify an earlier review.
type Export struct {
	AvailableAt time.Time       `json:"available_at"`
	Document    json.RawMessage `json:"export"`
}

type Input struct {
	Schema            string                     `json:"schema"`
	Mode              string                     `json:"mode"`
	Scope             risk.Scope                 `json:"scope"`
	BaselineAt        time.Time                  `json:"baseline_at"`
	VerifyAt          time.Time                  `json:"verify_at"`
	At                time.Time                  `json:"at"`
	KnownAt           time.Time                  `json:"known_at"`
	Policy            json.RawMessage            `json:"policy"`
	Template          remediation.Template       `json:"template"`
	Change            verification.ChangeReceipt `json:"change"`
	Exports           []Export                   `json:"exports"`
	Review            *Receipt                   `json:"review,omitempty"`
	ApprovalAuthority *ApprovalAuthority         `json:"approval_authority,omitempty"`
	ChangeApproval    *ChangeApproval            `json:"change_approval,omitempty"`
}

// Receipt binds a synthetic review to a native record and the exact source
// contents. It is not a signature or an authenticated external approval.
type Receipt struct {
	ReviewerRef     string    `json:"reviewer_ref"`
	VerificationRef string    `json:"verification_ref"`
	EvidenceRef     string    `json:"evidence_ref"`
	At              time.Time `json:"at,omitzero"`
}

type Review struct {
	Receipt
	RecomputedRef         string `json:"recomputed_ref"`
	RecomputedEvidenceRef string `json:"recomputed_evidence_ref"`
	Matched               bool   `json:"matched"`
	State                 string `json:"state"`
	Reason                string `json:"reason_code"`
}

type Counts struct {
	Total   int `json:"total"`
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Pending int `json:"pending"`
}

type Summary struct {
	Affected         []string                    `json:"affected"`
	Protected        []string                    `json:"protected"`
	Changes          []remediation.BindingChange `json:"changes"`
	SharedStatus     string                      `json:"shared_status"`
	ExpectedRevision string                      `json:"expected_revision"`
	ObservedRevision string                      `json:"observed_revision"`
	CurrentRevision  string                      `json:"current_revision"`
	Readback         Counts                      `json:"readback"`
	Positive         Counts                      `json:"positive"`
	Negative         Counts                      `json:"negative"`
}

type Check struct {
	verification.ProbeCheck
	ToolDecision  string `json:"tool_decision"`
	BusinessState string `json:"business_state"`
}

// Source identifies one deduplicated export used by a given checkpoint.
// No source records or destination paths are copied into this manifest.
type Source struct {
	SourceID    string    `json:"source_id"`
	RunID       string    `json:"run_id"`
	Digest      string    `json:"input_digest"`
	EndedAt     time.Time `json:"ended_at"`
	AvailableAt time.Time `json:"available_at"`
	Phase       string    `json:"phase"`
}

type Followup struct {
	Inventory inventory.Snapshot          `json:"inventory"`
	Exposure  exposure.Report             `json:"exposure"`
	Activity  verification.ActivityReport `json:"activity"`
	Cases     []risk.Case                 `json:"cases"`
}

// Report preserves the native kernel outputs alongside a small, bilingual
// projection. The projected decision applies to the latest available evidence.
// The verification record always describes its own historical cutoff.
type Report struct {
	Schema            string                      `json:"schema"`
	Mode              string                      `json:"mode"`
	ReadOnly          bool                        `json:"read_only"`
	TenantID          string                      `json:"tenant_id"`
	Region            string                      `json:"region"`
	Environment       string                      `json:"environment"`
	Connector         string                      `json:"connector"`
	At                time.Time                   `json:"at"`
	KnownAt           time.Time                   `json:"known_at"`
	Decision          string                      `json:"decision"`
	CloseRecommended  bool                        `json:"close_recommended"`
	SummaryZH         string                      `json:"summary_zh"`
	SummaryEN         string                      `json:"summary_en"`
	ActionZH          string                      `json:"action_zh"`
	ActionEN          string                      `json:"action_en"`
	Summary           Summary                     `json:"summary"`
	Checks            []Check                     `json:"checks"`
	Sources           []Source                    `json:"sources"`
	Inventory         inventory.Snapshot          `json:"inventory"`
	Exposure          exposure.Report             `json:"exposure"`
	Baseline          risk.Case                   `json:"baseline"`
	Plan              remediation.Plan            `json:"plan"`
	ReadbackInventory inventory.Snapshot          `json:"readback_inventory"`
	ReadbackExposure  exposure.Report             `json:"readback_exposure"`
	Activity          verification.ActivityReport `json:"activity"`
	Verification      verification.Record         `json:"verification"`
	Review            Review                      `json:"review"`
	Approval          ApprovalCheck               `json:"approval"`
	Reviewed          risk.Case                   `json:"reviewed"`
	Followup          *Followup                   `json:"followup,omitempty"`
	Current           risk.Case                   `json:"current"`
}
