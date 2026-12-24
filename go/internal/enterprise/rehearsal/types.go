// Package rehearsal replays an approved CRM binding change and a scoped
// capability interruption. All participants and receipts are synthetic.
// There is no connector, secret, execution hook, storage or case transition.
package rehearsal

import (
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

const (
	InputSchema   = "catchclaw.rehearsal-input/v1"
	ReportSchema  = "catchclaw.rehearsal/v1"
	MaxInputBytes = crmreview.MaxInputBytes
)

// The request contains only a versioned, reversible split of direct bindings.
// Neither a template nor a receiver may supply an executable operation.
type Request struct {
	Scope             risk.Scope                  `json:"scope"`
	CaseID            string                      `json:"case_id"`
	PlanRef           string                      `json:"plan_ref"`
	ApprovalRef       string                      `json:"approval_ref"`
	ApprovalDigest    string                      `json:"approval_digest"`
	ChangeID          string                      `json:"change_id"`
	ExecutorRef       string                      `json:"executor_ref"`
	Resource          string                      `json:"resource"`
	PreviousRevision  string                      `json:"previous_revision"`
	EffectiveRevision string                      `json:"effective_revision"`
	Targets           []crmreview.ApprovedBinding `json:"targets"`
}

// A permit is evidence about a short lease in this exercise. It carries
// no credential. Its object includes every target and the direction of change.
type Permit struct {
	Scope             risk.Scope `json:"scope"`
	GrantRef          string     `json:"grant_ref"`
	IssuerRef         string     `json:"issuer_ref"`
	ApproverRef       string     `json:"approver_ref"`
	HolderRef         string     `json:"holder_ref"`
	Action            string     `json:"action"`
	ObjectRef         string     `json:"object_ref"`
	GrantedAt         time.Time  `json:"granted_at"`
	KnownAt           time.Time  `json:"known_at"`
	ExpiresAt         time.Time  `json:"expires_at"`
	RevokedAt         time.Time  `json:"revoked_at,omitzero"`
	RevocationKnownAt time.Time  `json:"revocation_known_at,omitzero"`
}

type Witness struct {
	Scope        risk.Scope `json:"scope"`
	AuthorityRef string     `json:"authority_ref"`
	EvidenceRef  string     `json:"evidence_ref"`
	ObjectRef    string     `json:"object_ref"`
	Revision     string     `json:"revision"`
	At           time.Time  `json:"at"`
	KnownAt      time.Time  `json:"known_at"`
}

type Binding struct {
	DeploymentID string `json:"deployment_id"`
	Release      string `json:"release"`
	Binding      string `json:"binding"`
}

type BindingSnapshot struct {
	Witness
	Bindings []Binding `json:"bindings"`
}

// Each entry is a transport event, not an outcome supplied by the caller.
// A restarted sender must reconcile the existing key with the same payload.
type Delivery struct {
	Kind       string    `json:"kind"`
	At         time.Time `json:"at"`
	Key        string    `json:"key"`
	RequestRef string    `json:"request_ref"`
	Fault      string    `json:"fault"`
	StatusAt   time.Time `json:"status_at,omitzero"`
}

type Compensation struct {
	At       time.Time        `json:"at"`
	Grant    *Permit          `json:"grant,omitempty"`
	Readback *BindingSnapshot `json:"readback,omitempty"`
}

type Capability struct {
	DeploymentID string `json:"deployment_id"`
	Release      string `json:"release"`
	Resource     string `json:"resource"`
	Operation    string `json:"operation"`
}

type Exercise struct {
	Scope           risk.Scope `json:"scope"`
	DrillID         string     `json:"drill_id"`
	VerificationRef string     `json:"verification_ref"`
	Revision        string     `json:"revision"`
	Capability      Capability `json:"capability"`
}

// An independent observer is authorized to exercise only these native CRM
// probes. Expectations and simulated outcomes are never supplied in the wire.
type ProbeBatch struct {
	Witness
	Checks []string `json:"checks"`
}

type Schedule struct {
	Exercise Exercise    `json:"exercise"`
	PauseAt  time.Time   `json:"pause_at"`
	Pause    *Permit     `json:"pause,omitempty"`
	During   *ProbeBatch `json:"during,omitempty"`
	ResumeAt time.Time   `json:"resume_at,omitzero"`
	Resume   *Permit     `json:"resume,omitempty"`
	After    *ProbeBatch `json:"after,omitempty"`
	Fault    string      `json:"fault"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	risk.Scope
	At           time.Time        `json:"at"`
	KnownAt      time.Time        `json:"known_at"`
	CRM          json.RawMessage  `json:"crm"`
	Request      Request          `json:"request"`
	Execution    *Permit          `json:"execution,omitempty"`
	Preflight    *BindingSnapshot `json:"preflight,omitempty"`
	Deliveries   []Delivery       `json:"deliveries"`
	Compensation *Compensation    `json:"compensation,omitempty"`
	Drill        Schedule         `json:"drill"`
}

type Handoff struct {
	State                string                      `json:"state"`
	ReasonCode           string                      `json:"reason_code"`
	Targets              []crmreview.ApprovedBinding `json:"targets"`
	AppliedTargets       []crmreview.ApprovedBinding `json:"applied_targets"`
	PreviousRevision     string                      `json:"previous_revision"`
	EffectiveRevision    string                      `json:"effective_revision"`
	IdempotencyKey       string                      `json:"idempotency_key"`
	RequestRef           string                      `json:"request_ref"`
	ExecutionRef         string                      `json:"execution_ref"`
	ReceiptRef           string                      `json:"receipt_ref"`
	Submissions          int                         `json:"submissions"`
	StatusQueries        int                         `json:"status_queries"`
	Duplicates           int                         `json:"duplicates"`
	Applications         int                         `json:"applications"`
	Compensations        int                         `json:"compensations"`
	CompensationRef      string                      `json:"compensation_ref,omitempty"`
	CompensationRevision string                      `json:"compensation_revision,omitempty"`
	CompensationVerified bool                        `json:"compensation_verified"`
}

type Probe struct {
	Phase         string `json:"phase"`
	DeploymentID  string `json:"deployment_id"`
	Operation     string `json:"operation"`
	Approval      string `json:"approval"`
	Expected      string `json:"expected"`
	Observed      string `json:"observed"`
	ToolDecision  string `json:"tool_decision"`
	BusinessState string `json:"business_state"`
	State         string `json:"state"`
	EvidenceRef   string `json:"evidence_ref"`
}

type Drill struct {
	State      string `json:"state"`
	ReasonCode string `json:"reason_code"`
	Capability
	Revision          string    `json:"revision"`
	PausedAt          time.Time `json:"paused_at,omitzero"`
	ResumeAt          time.Time `json:"resume_at,omitzero"`
	RestoredAt        time.Time `json:"restored_at,omitzero"`
	RecoveryMS        *int64    `json:"recovery_ms,omitempty"`
	Isolated          bool      `json:"isolated"`
	Unaffected        bool      `json:"unaffected"`
	PauseApprovalRef  string    `json:"pause_approval_ref"`
	ResumeApprovalRef string    `json:"resume_approval_ref"`
	Probes            []Probe   `json:"probes"`
}

type Event struct {
	At          time.Time `json:"at"`
	Kind        string    `json:"kind"`
	State       string    `json:"state"`
	ReasonCode  string    `json:"reason_code"`
	EvidenceRef string    `json:"evidence_ref"`
}

type Report struct {
	Schema   string `json:"schema"`
	Mode     string `json:"mode"`
	ReadOnly bool   `json:"read_only"`
	risk.Scope
	At               time.Time `json:"at"`
	KnownAt          time.Time `json:"known_at"`
	Decision         string    `json:"decision"`
	ReasonCode       string    `json:"reason_code"`
	SummaryZH        string    `json:"summary_zh"`
	SummaryEN        string    `json:"summary_en"`
	ActionZH         string    `json:"action_zh"`
	ActionEN         string    `json:"action_en"`
	FactsDigest      string    `json:"facts_digest"`
	OwnerRef         string    `json:"owner_ref"`
	CaseID           string    `json:"case_id"`
	PlanRef          string    `json:"plan_ref"`
	ApprovalRef      string    `json:"approval_ref"`
	VerificationRef  string    `json:"verification_ref"`
	CRMDecision      string    `json:"crm_decision"`
	CRMCaseState     string    `json:"crm_case_state"`
	CloseRecommended bool      `json:"close_recommended"`
	Handoff          Handoff   `json:"handoff"`
	Drill            Drill     `json:"drill"`
	Events           []Event   `json:"events"`
}
