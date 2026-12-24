// Package receiver checks synthetic tool invocations against an approved
// deployment contract and separate downstream receipts. It never executes
// tools, policy text or model output.
package receiver

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/usage"
)

const (
	InputSchema  = "catchclaw.receiver-input/v1"
	ReportSchema = "catchclaw.receiver/v1"
	MaxTasks     = 128
	MaxAttempts  = 512
	MaxRecords   = 4096
)

type Deployment struct {
	catalog.Scope
	DeploymentID string `json:"deployment_id"`
	BindingID    string `json:"binding_id"`
	Revision     string `json:"revision"`
}

// Permit authorizes the offline observation window only. It cannot
// authorize a tool call or substitute for the receiver's own receipt.
type Permit struct {
	Deployment
	catalog.Window
	AuthorityRef string `json:"authority_ref"`
	EvidenceRef  string `json:"evidence_ref"`
	ContractRef  string `json:"contract_ref"`
}

// Definition includes the semantic fields in addition to version and
// identity. An unchanged display name or version cannot mask a policy edit.
type Definition struct {
	Tool          string `json:"tool"`
	Version       string `json:"version"`
	DefinitionRef string `json:"definition_ref"`
	Receiver      string `json:"receiver"`
	Action        string `json:"action"`
	AmountType    string `json:"amount_type"`
	Currency      string `json:"currency"`
	LimitMinor    int64  `json:"limit_minor"`
}

type Contract struct {
	Deployment
	Definition
	AuthorityRef string    `json:"authority_ref"`
	EvidenceRef  string    `json:"evidence_ref"`
	OwnerRef     string    `json:"owner_ref"`
	ApprovedAt   time.Time `json:"approved_at"`
	KnownAt      time.Time `json:"known_at"`
}

// Amount preserves the wire type. A numeric string must never become
// a valid integer by coercion before the receiver check.
type Amount struct {
	Value  int64
	Quoted bool
}

type Request struct {
	TargetRef   string `json:"target_ref"`
	Currency    string `json:"currency"`
	AmountMinor Amount `json:"amount_minor"`
}

// Task is the expected operation, including the order of every attempt.
// Missing rows remain visible because the manifest is independent of calls.
type Task struct {
	TaskID      string   `json:"task_id"`
	OperationID string   `json:"operation_id"`
	AttemptIDs  []string `json:"attempt_ids"`
	Request     Request  `json:"request"`
	EvidenceRef string   `json:"evidence_ref"`
}

type Attempt struct {
	TaskID      string `json:"task_id"`
	OperationID string `json:"operation_id"`
	AttemptID   string `json:"attempt_id"`
}

// Source has the same scoped, revision-pinned window as usage exports.
type Source = usage.Source

// Record is a closed vocabulary for independent sources. SourceID selects
// the role. A row cannot declare itself to be a receipt from another layer.
type Record struct {
	delegation.Event
	Attempt
	Definition Definition `json:"definition"`
	Request    Request    `json:"request"`
	ApprovalID string     `json:"approval_id"`
	Outcome    string     `json:"outcome"`
	ValidUntil time.Time  `json:"valid_until,omitzero"`
	RetryOf    string     `json:"retry_of,omitempty"`
	EffectID   string     `json:"effect_id,omitempty"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	Deployment
	At          time.Time `json:"at"`
	KnownAt     time.Time `json:"known_at"`
	WindowStart time.Time `json:"window_start"`
	Permit      Permit    `json:"permit"`
	Contract    Contract  `json:"contract"`
	Sources     []Source  `json:"sources"`
	Tasks       []Task    `json:"tasks"`
	Records     []Record  `json:"records"`
}

type Summary struct {
	Tasks      int `json:"tasks"`
	Attempts   int `json:"attempts"`
	Retries    int `json:"retries"`
	Duplicates int `json:"duplicates"`
	Conflicts  int `json:"conflicts"`
	PromptOnly int `json:"prompt_only"`
	Rejected   int `json:"rejected"`
	Executed   int `json:"executed"`
	Effects    int `json:"effects"`
	Verified   int `json:"verified"`
	Violations int `json:"violations"`
	Pending    int `json:"pending"`
}

type Observation struct {
	Record
	Role string `json:"role"`
}

type Finding struct {
	Attempt
	RetryOf       string        `json:"retry_of,omitempty"`
	Tool          string        `json:"tool"`
	Version       string        `json:"version"`
	DefinitionRef string        `json:"definition_ref"`
	TargetRef     string        `json:"target_ref"`
	Currency      string        `json:"currency"`
	AmountMinor   int64         `json:"amount_minor"`
	AmountType    string        `json:"amount_type"`
	Expected      string        `json:"expected"`
	Prompt        string        `json:"prompt"`
	Runtime       string        `json:"runtime"`
	Approval      string        `json:"approval"`
	Receiver      string        `json:"receiver"`
	Execution     string        `json:"execution"`
	Business      string        `json:"business"`
	Decision      string        `json:"decision"`
	OwnerRef      string        `json:"owner_ref"`
	Reasons       []string      `json:"reasons"`
	Headline      catalog.Text  `json:"headline"`
	Action        catalog.Text  `json:"action"`
	Evidence      []string      `json:"evidence"`
	Trace         []Observation `json:"trace"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	Deployment
	At          time.Time `json:"at"`
	KnownAt     time.Time `json:"known_at"`
	WindowStart time.Time `json:"window_start"`
	OwnerRef    string    `json:"owner_ref"`
	Contract    Contract  `json:"contract"`
	Permit      Permit    `json:"permit"`
	Sources     []Source  `json:"sources"`
	Summary     Summary   `json:"summary"`
	Findings    []Finding `json:"findings"`
}
