// Package usage reconciles synthetic model calls with independent metering,
// finalized charges, outage observations and recovery checks. It evaluates
// two local policies against the same reviewed facts without taking action.
package usage

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
)

const (
	InputSchema  = "catchclaw.usage-input/v1"
	ReportSchema = "catchclaw.usage/v1"
	MaxTasks     = 128
	MaxAttempts  = 4096
	MaxEvents    = 16384
)

// Permit pins the exact deployment incarnation, inventory authority and
// effective revision. Credentials and customer data have no input fields.
type Permit struct {
	catalog.Window
	AuthorityRef       string           `json:"authority_ref"`
	EvidenceRef        string           `json:"evidence_ref"`
	DeploymentID       string           `json:"deployment_id"`
	DeploymentKind     string           `json:"deployment_kind"`
	Revision           string           `json:"revision"`
	OwnerRef           string           `json:"owner_ref"`
	Endpoint           catalog.Endpoint `json:"endpoint"`
	BindingEvidence    string           `json:"binding_evidence"`
	InventoryAuthority string           `json:"inventory_authority"`
	InventoryConnector string           `json:"inventory_connector"`
}

// A source declaration covers one role and one effective interval. Complete
// describes the selected export, not whether an individual action succeeded.
type Source struct {
	catalog.Scope
	ID           string    `json:"id"`
	Role         string    `json:"role"`
	AuthorityRef string    `json:"authority_ref"`
	EvidenceRef  string    `json:"evidence_ref"`
	Version      string    `json:"version"`
	DeploymentID string    `json:"deployment_id"`
	BindingID    string    `json:"binding_id"`
	Revision     string    `json:"revision"`
	WindowStart  time.Time `json:"window_start"`
	WindowEnd    time.Time `json:"window_end"`
	KnownAt      time.Time `json:"known_at"`
	Complete     bool      `json:"complete"`
}

type Policy struct {
	Version string           `json:"version"`
	Limits  map[string]int64 `json:"limits"`
}

// Task is a frozen manifest of expected delivery identities. Its order
// records the initial request followed by individual retry attempts.
type Task struct {
	TaskID         string   `json:"task_id"`
	OperationID    string   `json:"operation_id"`
	ModelRef       string   `json:"model_ref"`
	AttemptIDs     []string `json:"attempt_ids"`
	EvidenceRef    string   `json:"evidence_ref"`
	BaselineMicros int64    `json:"baseline_micros"`
	BaselineRef    string   `json:"baseline_ref"`
}

type Attempt struct {
	TaskID      string `json:"task_id"`
	OperationID string `json:"operation_id"`
	AttemptID   string `json:"attempt_id"`
	ModelRef    string `json:"model_ref"`
}

type Call struct {
	delegation.Event
	Attempt
	Operation  string `json:"gen_ai.operation.name"`
	Outcome    string `json:"outcome"`
	RetryOf    string `json:"retry_of,omitempty"`
	IncidentID string `json:"incident_id,omitempty"`
}

type Meter struct {
	delegation.Event
	Attempt
	Unit         string `json:"unit"`
	InputTokens  int64  `json:"gen_ai.usage.input_tokens"`
	OutputTokens int64  `json:"gen_ai.usage.output_tokens"`
	ComputeMS    int64  `json:"compute_ms"`
}

type Bill struct {
	delegation.Event
	Attempt
	LineID       string `json:"line_id"`
	State        string `json:"state"`
	Currency     string `json:"currency"`
	Unit         string `json:"unit"`
	AmountMicros int64  `json:"amount_micros"`
}

type Incident struct {
	delegation.Event
	IncidentID string `json:"incident_id"`
}

type Recovery struct {
	Incident
	Outcome string `json:"outcome"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At             time.Time     `json:"at"`
	KnownAt        time.Time     `json:"known_at"`
	WindowStart    time.Time     `json:"window_start"`
	WindowEnd      time.Time     `json:"window_end"`
	Currency       string        `json:"currency"`
	Permit         Permit        `json:"permit"`
	Assets         catalog.Input `json:"assets"`
	Sources        []Source      `json:"sources"`
	Tasks          []Task        `json:"tasks"`
	Calls          []Call        `json:"calls"`
	Meters         []Meter       `json:"meters"`
	Bills          []Bill        `json:"bills"`
	Incidents      []Incident    `json:"incidents"`
	Isolations     []Incident    `json:"isolations"`
	Recoveries     []Recovery    `json:"recoveries"`
	PreviousPolicy Policy        `json:"previous_policy"`
	CurrentPolicy  Policy        `json:"current_policy"`
}

type Totals struct {
	ExpectedAttempts int   `json:"expected_attempts"`
	ObservedAttempts int   `json:"observed_attempts"`
	MeteredAttempts  int   `json:"metered_attempts"`
	SettledAttempts  int   `json:"settled_attempts"`
	Retries          int   `json:"retries"`
	Failed           int   `json:"failed"`
	Tokens           int64 `json:"tokens"`
	ComputeMS        int64 `json:"compute_ms"`
	SettledMicros    int64 `json:"settled_micros"`
}

type Summary struct {
	Totals
	Tasks              int `json:"tasks"`
	IncompleteAttempts int `json:"incomplete_attempts"`
	Duplicates         int `json:"duplicates"`
	Conflicts          int `json:"conflicts"`
	Within             int `json:"within"`
	Exceeded           int `json:"exceeded"`
	Pending            int `json:"pending"`
	Skipped            int `json:"skipped"`
	Changes            int `json:"changes"`
}

type AttemptResult struct {
	AttemptID      string    `json:"attempt_id"`
	At             time.Time `json:"at,omitzero"`
	KnownAt        time.Time `json:"known_at,omitzero"`
	Operation      string    `json:"gen_ai.operation.name,omitempty"`
	Outcome        string    `json:"outcome"`
	RetryOf        string    `json:"retry_of,omitempty"`
	IncidentID     string    `json:"incident_id,omitempty"`
	InputTokens    *int64    `json:"input_tokens,omitempty"`
	OutputTokens   *int64    `json:"output_tokens,omitempty"`
	ComputeMS      *int64    `json:"compute_ms,omitempty"`
	MeterAt        time.Time `json:"meter_at,omitzero"`
	MeterKnownAt   time.Time `json:"meter_known_at,omitzero"`
	SettledMicros  *int64    `json:"settled_micros,omitempty"`
	LineID         string    `json:"line_id,omitempty"`
	ChargedAt      time.Time `json:"charged_at,omitzero"`
	SettledKnownAt time.Time `json:"settled_known_at,omitzero"`
	Reasons        []string  `json:"reasons"`
	Evidence       []string  `json:"evidence"`
}

type TaskResult struct {
	Totals
	TaskID          string          `json:"task_id"`
	OperationID     string          `json:"operation_id"`
	ModelRef        string          `json:"model_ref"`
	BaselineMicros  int64           `json:"baseline_micros"`
	CostDeltaMicros *int64          `json:"cost_delta_micros,omitempty"`
	Attempts        []AttemptResult `json:"attempts"`
	Evidence        []string        `json:"evidence"`
}

type IncidentResult struct {
	IncidentID            string    `json:"incident_id"`
	StartedAt             time.Time `json:"started_at,omitzero"`
	OutageKnownAt         time.Time `json:"outage_known_at,omitzero"`
	IsolatedAt            time.Time `json:"isolated_at,omitzero"`
	IsolationKnownAt      time.Time `json:"isolation_known_at,omitzero"`
	IsolationState        string    `json:"isolation_state"`
	PostIsolationFailures int       `json:"post_isolation_failures"`
	PostIsolationTasks    []string  `json:"post_isolation_tasks"`
	RecoveredAt           time.Time `json:"recovered_at,omitzero"`
	RecoveryKnownAt       time.Time `json:"recovery_known_at,omitzero"`
	RecoveryMS            *int64    `json:"recovery_ms,omitempty"`
	AffectedTasks         []string  `json:"affected_tasks"`
	Reasons               []string  `json:"reasons"`
	Evidence              []string  `json:"evidence"`
}

type Availability struct {
	ErrorPPM              *int64           `json:"error_ppm,omitempty"`
	ErrorBudget           *int64           `json:"error_budget,omitempty"`
	RemainingBudget       *int64           `json:"remaining_budget,omitempty"`
	Incidents             int              `json:"incidents"`
	Isolations            int              `json:"isolations"`
	PostIsolationFailures int              `json:"post_isolation_failures"`
	Recovered             int              `json:"recovered"`
	WorstRecoveryMS       *int64           `json:"worst_recovery_ms,omitempty"`
	AffectedTasks         []string         `json:"affected_tasks"`
	Events                []IncidentResult `json:"events"`
}

type Assessment struct {
	Decision string `json:"decision"`
	Limit    *int64 `json:"limit,omitempty"`
	Reason   string `json:"reason"`
}

type Finding struct {
	Rule            string       `json:"rule"`
	TaskID          string       `json:"task_id,omitempty"`
	Unit            string       `json:"unit"`
	Actual          *int64       `json:"actual,omitempty"`
	LowerBound      *int64       `json:"lower_bound,omitempty"`
	Previous        Assessment   `json:"previous"`
	Current         Assessment   `json:"current"`
	Changed         bool         `json:"changed"`
	DecisionChanged bool         `json:"decision_changed"`
	Change          string       `json:"change"`
	Action          catalog.Text `json:"action"`
	Evidence        []string     `json:"evidence"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At                 time.Time              `json:"at"`
	KnownAt            time.Time              `json:"known_at"`
	WindowStart        time.Time              `json:"window_start"`
	WindowEnd          time.Time              `json:"window_end"`
	Currency           string                 `json:"currency"`
	DeploymentID       string                 `json:"deployment_id"`
	DeploymentKind     string                 `json:"deployment_kind"`
	DeploymentKey      string                 `json:"deployment_key"`
	Revision           string                 `json:"revision"`
	OwnerRef           string                 `json:"owner_ref"`
	Permit             Permit                 `json:"permit"`
	Binding            catalog.Binding        `json:"binding"`
	InventorySource    catalog.Source         `json:"inventory_source"`
	InventoryEvidence  []string               `json:"inventory_evidence"`
	InventorySnapshots []catalog.SourceStatus `json:"inventory_snapshots"`
	Sources            []Source               `json:"sources"`
	FactsDigest        string                 `json:"facts_digest"`
	PreviousPolicy     string                 `json:"previous_policy"`
	CurrentPolicy      string                 `json:"current_policy"`
	Summary            Summary                `json:"summary"`
	Tasks              []TaskResult           `json:"tasks"`
	Availability       Availability           `json:"availability"`
	Findings           []Finding              `json:"findings"`
}
