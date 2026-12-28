// Package crossplatform links reported task histories under an independent
// operator registration. It neither acquires evidence nor authorizes actions.
package crossplatform

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const (
	MappingSchema = "catchclaw.cross-platform-mappings/v1"
	ReportSchema  = "catchclaw.cross-platform-behavior/v1"
)

// An Endpoint names all three registered sources. A connector or native task
// name on its own never selects another source.
type Endpoint struct {
	Scope              ingest.Scope `json:"scope"`
	TaskSourceID       string       `json:"task_source_id"`
	InvocationSourceID string       `json:"invocation_source_id"`
	OutcomeSourceID    string       `json:"outcome_source_id"`
}

// Mapping is operator evidence. Revision is local to one required endpoint.
// The effective interval is [ValidFrom, ValidUntil).
type Mapping struct {
	Endpoint     Endpoint  `json:"endpoint"`
	NativeTaskID string    `json:"native_task_id"`
	ProofRef     string    `json:"proof_ref"`
	Revision     uint64    `json:"revision"`
	ValidFrom    time.Time `json:"valid_from"`
	ValidUntil   time.Time `json:"valid_until"`
	KnownAt      time.Time `json:"known_at"`
	Revoked      bool      `json:"revoked"`
}

// MappingSet covers one enterprise root. Required is independent of Mappings
// so an absent mapping remains visible in the denominator.
type MappingSet struct {
	Schema     string     `json:"schema"`
	TenantID   string     `json:"tenant_id"`
	Region     string     `json:"region"`
	RootTaskID string     `json:"root_task_id"`
	Required   []Endpoint `json:"required"`
	Mappings   []Mapping  `json:"mappings"`
}

type Query struct {
	TenantID   string    `json:"tenant_id"`
	Region     string    `json:"region"`
	RootTaskID string    `json:"root_task_id"`
	At         time.Time `json:"at"`
	KnownAt    time.Time `json:"known_at"`
}

type MappingState struct {
	Endpoint Endpoint `json:"endpoint"`
	Status   string   `json:"status"`
	Current  *Mapping `json:"current,omitempty"`
	Reasons  []string `json:"reasons"`
}

// Coverage concerns only the selected, presently authorized source prefix.
// A complete prefix is not a guarantee of producer completeness.
type Coverage struct {
	Scope          ingest.Scope `json:"scope"`
	SourceID       string       `json:"source_id"`
	Role           string       `json:"role"`
	AuthorityRef   string       `json:"authority_ref,omitempty"`
	Active         bool         `json:"active"`
	Gap            bool         `json:"gap"`
	Complete       bool         `json:"complete"`
	VisibleBatches int          `json:"visible_batches"`
	LastReceivedAt time.Time    `json:"last_received_at,omitzero"`
	Reasons        []string     `json:"reasons"`
}

// Citation resolves an evidence_refs entry to an exact source observation.
// KnownAt is the time of receipt, not the producer's export cutoff.
type Citation struct {
	Scope          ingest.Scope `json:"scope"`
	SourceID       string       `json:"source_id"`
	Sequence       uint64       `json:"sequence"`
	SourceRunRef   string       `json:"source_run_ref"`
	ObservationRef string       `json:"observation_ref"`
	Revision       string       `json:"source_revision"`
	At             time.Time    `json:"at"`
	KnownAt        time.Time    `json:"known_at"`
}

type Evidence struct {
	Scope        ingest.Scope `json:"scope"`
	At           time.Time    `json:"at"`
	KnownAt      time.Time    `json:"known_at"`
	EvidenceRefs []string     `json:"evidence_refs"`
}

type Task struct {
	Evidence
	TaskID       string `json:"task_id"`
	ActorRef     string `json:"actor_ref"`
	DeploymentID string `json:"deployment_id"`
}

type Delegation struct {
	Evidence
	ParentTaskID string `json:"parent_task_id"`
	ChildTaskID  string `json:"child_task_id"`
	DelegatorRef string `json:"delegator_ref"`
	DelegateRef  string `json:"delegate_ref"`
}

type Attempt struct {
	Evidence
	TaskID       string `json:"task_id"`
	AttemptID    string `json:"attempt_id"`
	OperationID  string `json:"operation_id,omitempty"`
	ActorRef     string `json:"actor_ref"`
	DeploymentID string `json:"deployment_id"`
	Operation    string `json:"operation"`
	Status       string `json:"status"`
}

type Outcome struct {
	Evidence
	TaskID        string `json:"task_id"`
	AttemptID     string `json:"attempt_id"`
	TransactionID string `json:"transaction_id,omitempty"`
	ReversalOf    string `json:"reversal_of,omitempty"`
	Status        string `json:"status"`
}

type Counts struct {
	Platforms       int `json:"platforms"`
	Tasks           int `json:"tasks"`
	Delegations     int `json:"delegations"`
	Calls           int `json:"calls"`
	SuccessfulCalls int `json:"successful_calls"`
	Outcomes        int `json:"outcomes"`
	BusinessEffects int `json:"business_effects"`
	Unresolved      int `json:"unresolved"`
}

type Report struct {
	Schema string `json:"schema"`
	Query
	Generation  uint64         `json:"generation"`
	Decision    string         `json:"decision"`
	Complete    bool           `json:"complete"`
	Reasons     []string       `json:"reasons"`
	Mappings    []MappingState `json:"mappings"`
	Missing     []Endpoint     `json:"missing"`
	Coverage    []Coverage     `json:"coverage"`
	Tasks       []Task         `json:"tasks"`
	Delegations []Delegation   `json:"delegations"`
	Attempts    []Attempt      `json:"attempts"`
	Outcomes    []Outcome      `json:"outcomes"`
	// PendingOutcomes preserves reported evidence with no attributable terminal
	// receipt. It does not contribute to terminal outcome or effect counts.
	PendingOutcomes []Outcome  `json:"pending_outcomes,omitempty"`
	Counts          Counts     `json:"counts"`
	Citations       []Citation `json:"citations"`
}
