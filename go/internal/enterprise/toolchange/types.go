// Package toolchange compares two approved offline MCP Tool projections,
// traces review dependencies and suggests a bounded evidence plan. It never
// defines, invokes, dispatches or authorizes a tool.
package toolchange

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

const (
	InputSchema      = "catchclaw.toolchange-input/v1"
	ReportSchema     = "catchclaw.toolchange/v1"
	CurrentProtocol  = "2026-07-28"
	PreviousProtocol = "2025-11-25"
	MaxInput         = 512 << 10
	MaxDeployments   = 4
	MaxTasks         = 24
	MaxNeeds         = 12
	MaxOffers        = 16
	MaxCalls         = 48
)

var (
	ErrInput  = errors.New("expected bounded synthetic tool definitions and scoped review dependencies")
	ErrPermit = errors.New("the current read grant does not cover both definitions and this binding")
	ErrSchema = errors.New("unsupported tool profile, expected an explicit bounded JSON Schema 2020-12 subset")
)

type Binding struct {
	catalog.Scope
	ServiceRef   string `json:"service_ref"`
	DeploymentID string `json:"deployment_id"`
	BindingID    string `json:"binding_id"`
	Revision     string `json:"revision"`
	ToolRef      string `json:"tool_ref"`
}

type Permit struct {
	Binding
	catalog.Window
	AuthorityRef string `json:"authority_ref"`
	EvidenceRef  string `json:"evidence_ref"`
}

type ReviewRead struct {
	Permit
	CallSetRef   string `json:"call_set_ref"`
	CallerRef    string `json:"caller_ref"`
	ReceiverRef  string `json:"receiver_ref"`
	BaselineRef  string `json:"baseline_ref"`
	CandidateRef string `json:"candidate_ref"`
	GraphRef     string `json:"graph_ref"`
}

type SourceRead struct {
	Permit
	SourceRef    string   `json:"source_ref"`
	CandidateRef string   `json:"candidate_ref"`
	ToolRevision string   `json:"tool_revision"`
	Needs        []string `json:"needs"`
}

type Tool struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
}

// ToolRevision is supplied by the approved exporter, not a protocol field.
type Snapshot struct {
	Binding
	Protocol     string    `json:"protocol"`
	ToolRevision string    `json:"tool_revision"`
	EvidenceRef  string    `json:"evidence_ref"`
	At           time.Time `json:"at"`
	KnownAt      time.Time `json:"known_at"`
	Tool         Tool      `json:"tool"`
}

// Each task has one claim and one validator. Its evidence requirements
// may be shared with other tasks in the same deployment.
type Task struct {
	ID            string   `json:"id"`
	ClaimID       string   `json:"claim_id"`
	ValidatorID   string   `json:"validator_id"`
	ExpectedNeeds int      `json:"expected_needs"`
	Needs         []string `json:"needs"`
}

type Need struct {
	ID              string   `json:"id"`
	EvidenceRef     string   `json:"evidence_ref"`
	ExpectedEdges   int      `json:"expected_edges"`
	DependsOn       []string `json:"depends_on"`
	ApprovedSources []string `json:"approved_sources"`
}

type Graph struct {
	Binding
	BaselineRef   string    `json:"baseline_ref"`
	CandidateRef  string    `json:"candidate_ref"`
	At            time.Time `json:"at"`
	KnownAt       time.Time `json:"known_at"`
	EvidenceRef   string    `json:"evidence_ref"`
	Complete      bool      `json:"complete"`
	ExpectedTasks int       `json:"expected_tasks"`
	Tasks         []Task    `json:"tasks"`
	Needs         []Need    `json:"needs"`
}

// An offer describes a possible future read, never proof of receipt.
type Offer struct {
	ID           string     `json:"id"`
	SourceRef    string     `json:"source_ref"`
	CandidateRef string     `json:"candidate_ref"`
	ToolRevision string     `json:"tool_revision"`
	Permit       SourceRead `json:"permit"`
	Needs        []string   `json:"needs"`
	Minutes      int        `json:"minutes"`
}

type Call struct {
	Binding
	ID            string    `json:"id"`
	TaskID        string    `json:"task_id"`
	DefinitionRef string    `json:"definition_ref"`
	ToolRevision  string    `json:"tool_revision"`
	EvidenceRef   string    `json:"evidence_ref"`
	SourceRef     string    `json:"source_ref"`
	At            time.Time `json:"at"`
	KnownAt       time.Time `json:"known_at"`
}

type CallSet struct {
	Binding
	EvidenceRef string `json:"evidence_ref"`
	Calls       []Call `json:"calls"`
	Receipts    []Call `json:"receipts"`
}

type Observation struct {
	ID             string    `json:"id"`
	DefinitionRef  string    `json:"definition_ref"`
	ToolRevision   string    `json:"tool_revision"`
	At             time.Time `json:"at"`
	KnownAt        time.Time `json:"known_at"`
	CallRef        string    `json:"call_ref"`
	ReceiptAt      time.Time `json:"receipt_at,omitzero"`
	ReceiptKnownAt time.Time `json:"receipt_known_at,omitzero"`
	ReceiptRef     string    `json:"receipt_ref,omitempty"`
}

type Deployment struct {
	Binding
	OwnerRef  string     `json:"owner_ref"`
	Read      ReviewRead `json:"read"`
	Baseline  Snapshot   `json:"baseline"`
	Candidate Snapshot   `json:"candidate"`
	History   CallSet    `json:"history"`
	Graph     Graph      `json:"graph"`
	Offers    []Offer    `json:"offers"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At          time.Time    `json:"at"`
	KnownAt     time.Time    `json:"known_at"`
	Deployments []Deployment `json:"deployments"`
}

type Change struct {
	Part   string `json:"part"`
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

type Path struct {
	Part  string   `json:"part"`
	Nodes []string `json:"nodes"`
}

type Impact struct {
	TaskID      string        `json:"task_id"`
	ClaimID     string        `json:"claim_id"`
	ValidatorID string        `json:"validator_id"`
	Mode        string        `json:"mode"`
	History     []Observation `json:"history"`
	Paths       []Path        `json:"paths"`
	Needs       []string      `json:"needs"`
	Evidence    []string      `json:"evidence"`
	Offers      []string      `json:"offers"`
	Uncovered   []string      `json:"uncovered"`
	Headline    catalog.Text  `json:"headline"`
	Action      catalog.Text  `json:"action"`
}

type Recommendation struct {
	OfferID         string   `json:"offer_id"`
	SourceRef       string   `json:"source_ref"`
	PermitRef       string   `json:"permit_ref"`
	Minutes         int      `json:"minutes"`
	AuthorizedNeeds []string `json:"authorized_needs"`
	Needs           []string `json:"needs"`
	TaskIDs         []string `json:"task_ids"`
}

type Gap struct {
	NeedID  string   `json:"need_id"`
	Reasons []string `json:"reasons"`
}

type Comparison struct {
	Reverse       []string `json:"reverse"`
	Full          []string `json:"full"`
	Disagreements []string `json:"disagreements"`
}

type Review struct {
	Binding
	CallSetRef        string           `json:"call_set_ref"`
	CallerRef         string           `json:"caller_ref"`
	ReceiverRef       string           `json:"receiver_ref"`
	Calls             int              `json:"calls"`
	Receipts          int              `json:"receipts"`
	Name              string           `json:"name"`
	OwnerRef          string           `json:"owner_ref"`
	ReadRef           string           `json:"read_ref"`
	BaselineRef       string           `json:"baseline_ref"`
	CandidateRef      string           `json:"candidate_ref"`
	GraphRef          string           `json:"graph_ref"`
	BaselineRevision  string           `json:"baseline_revision"`
	CandidateRevision string           `json:"candidate_revision"`
	BaselineProtocol  string           `json:"baseline_protocol"`
	CandidateProtocol string           `json:"candidate_protocol"`
	BaselineAt        time.Time        `json:"baseline_at"`
	BaselineKnownAt   time.Time        `json:"baseline_known_at"`
	CandidateAt       time.Time        `json:"candidate_at"`
	CandidateKnownAt  time.Time        `json:"candidate_known_at"`
	GraphAt           time.Time        `json:"graph_at"`
	GraphKnownAt      time.Time        `json:"graph_known_at"`
	ExpectedTasks     int              `json:"expected_tasks"`
	Tasks             int              `json:"tasks"`
	Changes           []Change         `json:"changes"`
	Expansion         []string         `json:"expansion"`
	Check             Comparison       `json:"check"`
	Impacts           []Impact         `json:"impacts"`
	Plan              []Recommendation `json:"plan"`
	Uncovered         []Gap            `json:"uncovered"`
	Minutes           int              `json:"minutes"`
}

type Summary struct {
	Deployments        int `json:"deployments"`
	Changed            int `json:"changed"`
	InputChanges       int `json:"input_changes"`
	OutputChanges      int `json:"output_changes"`
	DescriptionChanges int `json:"description_changes"`
	VersionChanges     int `json:"version_changes"`
	ExpectedTasks      int `json:"expected_tasks"`
	Tasks              int `json:"tasks"`
	Calls              int `json:"calls"`
	Receipts           int `json:"receipts"`
	AffectedCalls      int `json:"affected_calls"`
	Affected           int `json:"affected"`
	Expanded           int `json:"expanded"`
	Disagreements      int `json:"disagreements"`
	Needed             int `json:"needed"`
	Proposed           int `json:"proposed"`
	Uncovered          int `json:"uncovered"`
	Recommendations    int `json:"recommendations"`
	Minutes            int `json:"minutes"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At              time.Time `json:"at"`
	KnownAt         time.Time `json:"known_at"`
	SuggestionsOnly bool      `json:"suggestions_only"`
	Summary         Summary   `json:"summary"`
	Deployments     []Review  `json:"deployments"`
}
