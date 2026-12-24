// Package knowledge replays synthetic document, retrieval, memory and model
// delivery metadata. No prompt, body, endpoint or live credential is needed.
package knowledge

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/usage"
)

const (
	InputSchema  = "catchclaw.knowledge-input/v1"
	ReportSchema = "catchclaw.knowledge/v1"
	MaxPaths     = 64
	MaxCalls     = 256
	MaxRecords   = 4096
	MaxCitations = 8192
)

type Deployment struct {
	catalog.Scope
	DeploymentID string `json:"deployment_id"`
	BindingID    string `json:"binding_id"`
	Revision     string `json:"revision"`
}

// Permit restricts inspection. Source ACLs separately determine whether a
// subject could read or retain a particular version of a document.
type Permit struct {
	Deployment
	catalog.Window
	AuthorityRef string `json:"authority_ref"`
	EvidenceRef  string `json:"evidence_ref"`
	PolicyRef    string `json:"policy_ref"`
}

type Destination struct {
	ModelRef     string `json:"model_ref"`
	ModelVersion string `json:"model_version"`
	Region       string `json:"region"`
}

type Lane struct {
	Destination
	MaxClass string `json:"max_class"`
}

type Policy struct {
	Deployment
	OwnerRef            string    `json:"owner_ref"`
	AuthorityRef        string    `json:"authority_ref"`
	EvidenceRef         string    `json:"evidence_ref"`
	ApprovedAt          time.Time `json:"approved_at"`
	KnownAt             time.Time `json:"known_at"`
	Primary             Lane      `json:"primary"`
	Fallback            Lane      `json:"fallback"`
	MaxRetentionSeconds int       `json:"max_retention_seconds"`
}

type Call struct {
	CallID      string    `json:"call_id"`
	At          time.Time `json:"at"`
	EvidenceRef string    `json:"evidence_ref"`
}

// The path identifies one scoped access relationship. DisplayName is a
// synthetic label only. It is never a document, principal or memory key.
type Path struct {
	PathID      string `json:"path_id"`
	DocumentID  string `json:"document_id"`
	DisplayName string `json:"display_name"`
	SubjectID   string `json:"subject_id"`
	TeamID      string `json:"team_id"`
	SessionID   string `json:"session_id"`
	MemoryID    string `json:"memory_id"`
	MemoryKind  string `json:"memory_kind"`
	OwnerRef    string `json:"owner_ref"`
	EvidenceRef string `json:"evidence_ref"`
	Calls       []Call `json:"calls"`
}

type Source = usage.Source

// Record is a single typed observation. SourceID selects a predeclared
// role. Only temporal snapshots may have ValidUntil. A transfer must name
// the route branch, destination and the exact independent receipt binding.
type Record struct {
	Deployment
	delegation.Event
	PathID      string       `json:"path_id"`
	DocumentID  string       `json:"document_id"`
	SubjectID   string       `json:"subject_id"`
	TeamID      string       `json:"team_id"`
	Version     string       `json:"version"`
	ACLRevision string       `json:"acl_revision"`
	DataClass   string       `json:"data_class"`
	State       string       `json:"state"`
	ValidUntil  time.Time    `json:"valid_until,omitzero"`
	SessionID   string       `json:"session_id,omitempty"`
	MemoryID    string       `json:"memory_id,omitempty"`
	MemoryKind  string       `json:"memory_kind,omitempty"`
	SavedAt     time.Time    `json:"saved_at,omitzero"`
	ExpiresAt   time.Time    `json:"expires_at,omitzero"`
	DeletionID  string       `json:"deletion_id,omitempty"`
	CallID      string       `json:"call_id,omitempty"`
	Via         string       `json:"via,omitempty"`
	Branch      string       `json:"branch,omitempty"`
	TransferID  string       `json:"transfer_id,omitempty"`
	Destination *Destination `json:"destination,omitempty"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	Deployment
	At          time.Time `json:"at"`
	KnownAt     time.Time `json:"known_at"`
	WindowStart time.Time `json:"window_start"`
	Permit      Permit    `json:"permit"`
	Policy      Policy    `json:"policy"`
	Sources     []Source  `json:"sources"`
	Paths       []Path    `json:"paths"`
	Records     []Record  `json:"records"`
}

type Summary struct {
	Paths      int `json:"paths"`
	Calls      int `json:"calls"`
	Reachable  int `json:"reachable"`
	Read       int `json:"read"`
	Retained   int `json:"retained"`
	Delivered  int `json:"delivered"`
	Deleted    int `json:"deleted"`
	Repaired   int `json:"repaired"`
	Reopened   int `json:"reopened"`
	Verified   int `json:"verified"`
	Violations int `json:"violations"`
	Pending    int `json:"pending"`
	Duplicates int `json:"duplicates"`
	Conflicts  int `json:"conflicts"`
}

type Observation struct {
	Record
	Role string `json:"role"`
}

type Route struct {
	Destination
	DeliveredTo   *Destination `json:"delivered_to,omitempty"`
	Branch        string       `json:"branch"`
	Outcome       string       `json:"outcome"`
	Transfer      string       `json:"transfer"`
	TransferID    string       `json:"transfer_id,omitempty"`
	Authorization string       `json:"authorization"`
}

type Finding struct {
	PathID           string        `json:"path_id"`
	CallID           string        `json:"call_id"`
	At               time.Time     `json:"at"`
	DocumentID       string        `json:"document_id"`
	DisplayName      string        `json:"display_name"`
	Version          string        `json:"version"`
	ACLRevision      string        `json:"acl_revision"`
	DataClass        string        `json:"data_class"`
	SubjectID        string        `json:"subject_id"`
	TeamID           string        `json:"team_id"`
	MemoryID         string        `json:"memory_id"`
	MemoryKind       string        `json:"memory_kind"`
	OwnerRef         string        `json:"owner_ref"`
	Authorization    string        `json:"authorization"`
	AuthorizationNow string        `json:"authorization_now"`
	VersionNow       string        `json:"version_now"`
	ACLRevisionNow   string        `json:"acl_revision_now"`
	DataClassNow     string        `json:"data_class_now"`
	ReachabilityNow  string        `json:"reachability_now"`
	MemoryNow        string        `json:"memory_now"`
	EventDecision    string        `json:"event_decision"`
	Reachability     string        `json:"reachability"`
	Retrieval        string        `json:"retrieval"`
	Memory           string        `json:"memory"`
	Primary          string        `json:"primary"`
	Fallback         string        `json:"fallback"`
	Transfer         string        `json:"transfer"`
	Decision         string        `json:"decision"`
	Lifecycle        string        `json:"lifecycle"`
	Reasons          []string      `json:"reasons"`
	Gaps             []string      `json:"gaps"`
	Evidence         []string      `json:"evidence"`
	Trace            []Observation `json:"trace"`
	Routes           []Route       `json:"routes"`
	Headline         catalog.Text  `json:"headline"`
	Action           catalog.Text  `json:"action"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	Deployment
	At          time.Time `json:"at"`
	KnownAt     time.Time `json:"known_at"`
	WindowStart time.Time `json:"window_start"`
	OwnerRef    string    `json:"owner_ref"`
	Policy      Policy    `json:"policy"`
	Permit      Permit    `json:"permit"`
	Sources     []Source  `json:"sources"`
	Summary     Summary   `json:"summary"`
	Findings    []Finding `json:"findings"`
}
