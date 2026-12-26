package remediation

import (
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

const (
	DraftSchema        = "catchclaw.repair-drafts/v1"
	DraftReceiptSchema = "catchclaw.repair-draft-choice/v1"
)

var (
	errDraftSource = errors.New("expected the registered synthetic CRM source and its matching repair plan")
	errDraftChoice = errors.New("expected a current local comparison and an available review choice")
)

// DraftSource reverses the crmreview -> remediation dependency. The caller
// loads built-in CRM scenarios only. The comparison pins their canonical
// inputs and independently reproduces the plan through CheckBindings.
type DraftSource func(string) ([]byte, Plan, risk.Case, error)

type DraftReport struct {
	Schema          string     `json:"schema"`
	ID              string     `json:"report_id,omitempty"`
	Mode            string     `json:"mode"`
	ReadOnly        bool       `json:"read_only"`
	Scope           risk.Scope `json:"scope"`
	At              time.Time  `json:"at"`
	ExpectationsRef string     `json:"expectations_ref"`
	Rows            []DraftRow `json:"rows"`
	Score           DraftScore `json:"score"`
	// Choices can be taken only on an intact, freshly computed report.
	// A serialized report is for display and cannot be submitted as input.
	computed string
}

type DraftRow struct {
	ID                string          `json:"row_id"`
	Scenario          string          `json:"scenario"`
	SourceDigest      string          `json:"source_digest"`
	PlanRef           string          `json:"plan_ref"`
	CheckRef          string          `json:"check_ref"`
	EffectiveRevision string          `json:"effective_revision"`
	ExpectedRevision  string          `json:"expected_revision"`
	TemplateRef       string          `json:"template_ref"`
	TemplateState     string          `json:"template_state"`
	TemplateExpiresAt time.Time       `json:"template_expires_at"`
	CandidateRef      string          `json:"candidate_ref,omitempty"`
	Baseline          DraftAction     `json:"baseline"`
	Suggestion        *DraftAction    `json:"suggestion"`
	Expected          DraftAction     `json:"expected"`
	Citations         []DraftCitation `json:"citations"`
	Missing           []string        `json:"missing"`
	Reason            string          `json:"reason_code"`
	Fallback          bool            `json:"fallback"`
	BaselineCorrect   bool            `json:"baseline_correct"`
	SuggestionCorrect *bool           `json:"suggestion_correct"`
}

// A review-only label cannot become a BindingChange. It has no target
// value, executable command, approval field, deployment or closure method.
type DraftAction struct {
	Kind        string   `json:"kind"`
	Deployments []string `json:"deployments"`
}

type DraftCitation struct {
	Kind    string `json:"kind"`
	Ref     string `json:"ref"`
	Matched bool   `json:"matched"`
}

type DraftScore struct {
	Total                 int `json:"total"`
	Paired                int `json:"paired"`
	BaselineCorrect       int `json:"baseline_correct"`
	BaselinePairedCorrect int `json:"baseline_paired_correct"`
	SuggestionCorrect     int `json:"suggestion_correct"`
	Fallback              int `json:"fallback"`
}

// DraftReceipt is a preference receipt, never an approval or an event in
// a business journal. No source record or candidate text is copied into it.
type DraftReceipt struct {
	Schema            string `json:"schema"`
	ID                string `json:"receipt_id,omitempty"`
	ReportID          string `json:"report_id"`
	RowID             string `json:"row_id"`
	Scenario          string `json:"scenario"`
	SourceDigest      string `json:"source_digest"`
	PlanRef           string `json:"plan_ref"`
	CheckRef          string `json:"check_ref"`
	TemplateRef       string `json:"template_ref"`
	CandidateRef      string `json:"candidate_ref,omitempty"`
	BasisRef          string `json:"basis_ref"`
	Choice            string `json:"choice"`
	Reason            string `json:"reason_code"`
	Fallback          bool   `json:"fallback"`
	BaselineCorrect   bool   `json:"baseline_correct"`
	SuggestionCorrect *bool  `json:"suggestion_correct"`
	SelectedCorrect   *bool  `json:"selected_correct"`
}
