// Package dispatch schedules offline, synthetic checks and keeps the resulting
// tasks, source receipts and review history separate from a case's lifecycle.
package dispatch

import (
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const (
	Schema          = "catchclaw.dispatch/v1"
	phaseReady      = "ready"
	phaseDiscovery  = "discovery"
	phaseRepair     = "repair"
	phaseFollow     = "follow"
	defaultInterval = 300
	escalationDelay = 5 * time.Minute
	receiptLifetime = 15 * time.Minute
	backup          = "on-call"
)

// Command never accepts an outcome. Assessment is always performed by the
// registered local evaluator over authorized source exports.
type Command struct {
	Action          string       `json:"action"`
	Selection       string       `json:"selection,omitempty"`
	RequestID       string       `json:"request_id,omitempty"`
	IntervalSeconds int          `json:"interval_seconds,omitempty"`
	TaskID          string       `json:"task_id,omitempty"`
	LeadID          string       `json:"lead_id,omitempty"`
	Reason          string       `json:"reason,omitempty"`
	Claim           *Claim       `json:"claim,omitempty"`
	Receipt         *Receipt     `json:"receipt,omitempty"`
	ArchiveRound    uint64       `json:"archive_round,omitempty"`
	Observation     *Observation `json:"observation,omitempty"`
}

// A receipt supplies a registered source's original export, not a claim
// about whether an endpoint was compliant.
type Receipt struct {
	KnownAt      time.Time       `json:"known_at"`
	TaskID       string          `json:"task_id"`
	Grant        uint64          `json:"grant"`
	Revision     string          `json:"revision"`
	AuthorityRef string          `json:"authority_ref"`
	Export       json.RawMessage `json:"export"`
}

type Observation struct {
	Grant        uint64          `json:"grant"`
	AuthorityRef string          `json:"authority_ref"`
	Export       json.RawMessage `json:"export"`
}

// Claim selects evidence from the operator's independent local register.
// A browser cannot mint a binding or change its approved owner.
type Claim struct {
	AccountRef      string `json:"account_ref"`
	RegistrationRef string `json:"registration_ref"`
	ConfirmationRef string `json:"confirmation_ref"`
	Owner           string `json:"owner"`
}

type Scope struct {
	TenantID string `json:"tenant_id"`
	Region   string `json:"region"`
	ingest.Scope
}

type Preview struct {
	Targets        []string `json:"targets"`
	ExpectedTasks  int      `json:"expected_tasks"`
	MissingSources []string `json:"missing_sources"`
	Executors      []string `json:"executors"`
	Backup         string   `json:"backup"`
	MaxAgeMS       int64    `json:"max_age_ms"`
}

type Coverage struct {
	Total     int `json:"total"`
	Verified  int `json:"verified"`
	Confirmed int `json:"confirmed"`
	Expected  int `json:"expected"`
	Pending   int `json:"pending"`
	Overdue   int `json:"overdue"`
	Unclaimed int `json:"unclaimed"`
}

// Request records delivery separately from the eventual disposition.
// The source run was received even if this individual object was missing.
type Request struct {
	Role         string    `json:"role"`
	SourceID     string    `json:"source_id,omitempty"`
	Assignee     string    `json:"assignee"`
	Status       string    `json:"status"`
	Run          string    `json:"source_run_ref,omitempty"`
	Observations []string  `json:"observations,omitempty"`
	ObservedAt   time.Time `json:"observed_at,omitzero"`
	LastValidAt  time.Time `json:"last_valid_at,omitzero"`
	MissingSince time.Time `json:"missing_since,omitzero"`
}

type Task struct {
	ResultDigest string    `json:"result_digest,omitempty"`
	ID           string    `json:"id"`
	CaseID       string    `json:"case_id"`
	Check        string    `json:"check"`
	Subject      string    `json:"subject"`
	BindingID    string    `json:"binding_id"`
	RouteRef     string    `json:"route_ref"`
	Owner        string    `json:"owner"`
	Assignee     string    `json:"assignee"`
	Reason       string    `json:"reason"`
	Status       string    `json:"status"`
	Trigger      string    `json:"trigger"`
	Decision     string    `json:"decision"`
	Overdue      bool      `json:"overdue"`
	Revision     string    `json:"revision"`
	Grant        uint64    `json:"grant"`
	IssuedAt     time.Time `json:"issued_at"`
	DueAt        time.Time `json:"due_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	At           time.Time `json:"at"`
	KnownAt      time.Time `json:"known_at"`
	Requests     []Request `json:"requests"`
}

type Lead struct {
	ID            string    `json:"id"`
	Subject       string    `json:"subject"`
	BindingID     string    `json:"binding_id"`
	RouteRef      string    `json:"route_ref"`
	Status        string    `json:"status"`
	Owner         string    `json:"owner"`
	Reason        string    `json:"reason"`
	Provider      string    `json:"provider"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	EvidenceRef   string    `json:"evidence_ref"`
	Claimable     bool      `json:"claimable"`
	Claim         *Claim    `json:"claim,omitempty"`
	ClaimGrant    uint64    `json:"claim_grant,omitempty"`
	ExcludedUntil time.Time `json:"excluded_until,omitzero"`
}

type Event struct {
	Sequence      uint64    `json:"sequence"`
	At            time.Time `json:"at"`
	Kind          string    `json:"kind"`
	Subject       string    `json:"subject"`
	Reason        string    `json:"reason"`
	TaskID        string    `json:"task_id,omitempty"`
	CaseID        string    `json:"case_id,omitempty"`
	Revision      string    `json:"revision,omitempty"`
	Assignee      string    `json:"assignee,omitempty"`
	Grant         uint64    `json:"grant"`
	Round         uint64    `json:"round"`
	ArchiveDigest string    `json:"archive_digest,omitempty"`
}

type Snapshot struct {
	Schema          string            `json:"schema"`
	Mode            string            `json:"mode"`
	Scope           Scope             `json:"scope"`
	Enabled         bool              `json:"enabled"`
	Authorized      bool              `json:"authorized"`
	Grant           uint64            `json:"grant"`
	IntervalSeconds int               `json:"interval_seconds"`
	NextAt          time.Time         `json:"next_at,omitzero"`
	LastAt          time.Time         `json:"last_at,omitzero"`
	Phase           string            `json:"phase"`
	Round           uint64            `json:"round"`
	Preview         Preview           `json:"preview"`
	Coverage        Coverage          `json:"coverage"`
	Tasks           []Task            `json:"tasks"`
	Leads           []Lead            `json:"leads"`
	Events          []Event           `json:"events"`
	PastChecks      []PastCheck       `json:"past_checks,omitempty"`
	PastOmitted     uint64            `json:"past_omitted,omitempty"`
	ClaimedGateway  *GatewayDelivery  `json:"claimed_gateway,omitempty"`
	Inspection      *Inspection       `json:"inspection,omitempty"`
	Reports         []json.RawMessage `json:"reports,omitempty"`
}
