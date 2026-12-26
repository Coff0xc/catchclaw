// Package ticket reconciles bounded synthetic ticket exports with an
// independently reconstructed case view. No delivery, approval, ticket
// transition or case decision is performed here.
package ticket

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

const (
	InputSchema   = "catchclaw.ticket-exchange/v1"
	ReportSchema  = "catchclaw.ticket-reconciliation/v1"
	MaxBytes      = 256 << 10
	maxTargets    = 16
	maxChanges    = 256
	maxPages      = 16
	maxDeliveries = 256
	eventType     = "org.catchclaw.synthetic.ticket.status.v1"
)

// The display key and issue title are intentionally absent. A project move
// requires a new authorization even if the site's issue ID did not change.
type Issue struct {
	SiteRef   string `json:"site_ref"`
	ProjectID string `json:"project_id"`
	IssueID   string `json:"issue_id"`
}

// CaseID is produced by the workbench case key. It also commits to the
// connector, route or dependency slot, supplier identity and advisory.
type Target struct {
	CaseID       string `json:"case_id"`
	Kind         string `json:"kind"`
	Connector    string `json:"connector"`
	DeploymentID string `json:"deployment_id"`
	BindingID    string `json:"binding_id"`
	OwnerRef     string `json:"owner_ref"`
	Round        uint64 `json:"round"`
	ChangeRef    string `json:"change_ref"`
	Revision     string `json:"expected_revision"`
	Version      string `json:"expected_version,omitempty"`
	CheckRef     string `json:"business_check_ref,omitempty"`
}

type Plan struct {
	ID       string   `json:"id"`
	Revision uint64   `json:"revision"`
	Targets  []Target `json:"targets"`
}

type Binding struct {
	Issue
	PlanRef string `json:"plan_ref"`
}

type Permit struct {
	Binding
	catalog.Window
	AuthorityRef string `json:"authority_ref"`
	EvidenceRef  string `json:"evidence_ref"`
}

// Policy is supplied by the host. The exchange cannot select a new tenant,
// choose the issuer of a grant or redefine the approved deployment list.
type Policy struct {
	Scope                                             catalog.Scope
	Issue                                             Issue
	Plan                                              Plan
	Window                                            catalog.Window
	PermitRef, GrantAuthority, EventSource, ReaderRef string
}

type Transition struct {
	ID         string `json:"change_id"`
	From       string `json:"from_status_id"`
	To         string `json:"to_status_id"`
	Resolution string `json:"resolution_id,omitempty"`
}

type Change struct {
	Transition
	At time.Time `json:"effective_at"`
}

type Data struct {
	Binding
	Transition
}

// Event is a restricted structured JSON CloudEvent. A retry may supply a
// different local receipt time without changing the producer's event.
type Event struct {
	SpecVersion string    `json:"specversion"`
	ID          string    `json:"id"`
	Source      string    `json:"source"`
	Type        string    `json:"type"`
	Subject     string    `json:"subject"`
	Time        time.Time `json:"time"`
	ContentType string    `json:"datacontenttype"`
	Data        Data      `json:"data"`
}

type Delivery struct {
	ReceivedAt time.Time `json:"received_at"`
	Event      Event     `json:"event"`
}

type Observation struct {
	Binding
	ReaderRef   string    `json:"reader_ref"`
	EvidenceRef string    `json:"evidence_ref"`
	At          time.Time `json:"at"`
	KnownAt     time.Time `json:"known_at"`
}

type Page struct {
	Start   int      `json:"start_at"`
	Total   int      `json:"total"`
	Last    bool     `json:"is_last"`
	Changes []Change `json:"changes"`
}

type History struct {
	Observation
	Pages []Page `json:"pages"`
}

type Readback struct {
	Observation
	ChangeID   string    `json:"change_id"`
	UpdatedAt  time.Time `json:"updated_at"`
	StatusID   string    `json:"status_id"`
	Resolution string    `json:"resolution_id,omitempty"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At         time.Time  `json:"at"`
	KnownAt    time.Time  `json:"known_at"`
	Permit     Permit     `json:"permit"`
	Plan       Plan       `json:"plan"`
	Deliveries []Delivery `json:"deliveries"`
	History    *History   `json:"history,omitempty"`
	Readback   *Readback  `json:"readback,omitempty"`
}

// Fact is deliberately outside the wire type. Only the current, validated
// Go reports can supply a lifecycle, matching review and independent links.
type Fact struct {
	Scope                                                      catalog.Scope
	CaseID, Kind, Connector, DeploymentID, BindingID, OwnerRef string
	CaseDigest, Version, Revision, Decision                    string
	Lifecycle                                                  risk.Projection
	At, KnownAt                                                time.Time
	Review                                                     *Review
	Links                                                      []impact.Link
	Findings                                                   []delegation.Finding
}

type Review struct {
	ChangeRef, Revision, Version, CheckRef string
	AppliedAt, VerifiedAt                  time.Time
	Independent                            bool
}

type External struct {
	State          string       `json:"state"`
	Reason         string       `json:"reason"`
	StatusID       string       `json:"status_id,omitempty"`
	EffectiveAt    time.Time    `json:"effective_at,omitzero"`
	ReceivedAt     time.Time    `json:"received_at,omitzero"`
	ReadAt         time.Time    `json:"read_at,omitzero"`
	KnownAt        time.Time    `json:"known_at,omitzero"`
	HistoryKnownAt time.Time    `json:"history_known_at,omitzero"`
	ConfirmedAt    time.Time    `json:"confirmed_at,omitzero"`
	Changes        int          `json:"changes"`
	Pages          int          `json:"pages"`
	Notices        int          `json:"notices"`
	Duplicates     int          `json:"duplicates"`
	Evidence       []string     `json:"evidence,omitempty"`
	Next           catalog.Text `json:"next"`
}

type Outcome struct {
	OperationRef    string `json:"operation_ref"`
	CallID          string `json:"call_id"`
	FindingID       string `json:"finding_id"`
	Effect          string `json:"effect"`
	ReceiptID       string `json:"receipt_id,omitempty"`
	Transfer        string `json:"transfer"`
	TransferID      string `json:"transfer_id,omitempty"`
	Decision        string `json:"decision"`
	PendingEvidence bool   `json:"pending_evidence"`
}

type Business struct {
	Calls     int `json:"calls"`
	Effects   int `json:"effects"`
	Delivered int `json:"delivered"`
	Abnormal  int `json:"abnormal"`
	Pending   int `json:"pending"`
}

type Row struct {
	Target
	State        string       `json:"state"`
	Reason       string       `json:"reason"`
	CaseDigest   string       `json:"case_digest,omitempty"`
	CurrentRound uint64       `json:"current_round,omitempty"`
	VersionSeen  string       `json:"effective_version,omitempty"`
	RevisionSeen string       `json:"effective_revision,omitempty"`
	At           time.Time    `json:"at,omitzero"`
	KnownAt      time.Time    `json:"known_at,omitzero"`
	VerifiedAt   time.Time    `json:"verified_at,omitzero"`
	Calls        []Outcome    `json:"calls,omitempty"`
	Next         catalog.Text `json:"next"`
}

type Summary struct {
	Bindings int `json:"bindings"`
	Verified int `json:"verified"`
	Affected int `json:"affected"`
	Pending  int `json:"pending"`
	Reopened int `json:"reopened"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At          time.Time `json:"at"`
	KnownAt     time.Time `json:"known_at"`
	Binding     *Binding  `json:"binding,omitempty"`
	External    External  `json:"external"`
	Summary     Summary   `json:"summary"`
	Deployments []Row     `json:"deployments"`
	Business    *Business `json:"business,omitempty"`
}
