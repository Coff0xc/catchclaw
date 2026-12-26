// Package feedsync assembles bounded, authorized synthetic ingress exports.
// A receiver-owned contract is independent of the pages delivered by a sender.
// Only complete and current snapshots can reach the existing perimeter kernel.
package feedsync

import (
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

const (
	InputSchema    = "catchclaw.ingress-sync-input/v1"
	ContractSchema = "catchclaw.ingress-sync-contract/v1"
	DeliverySchema = "catchclaw.ingress-sync-delivery/v1"
	ReportSchema   = "catchclaw.ingress-sync/v1"

	maxPages       = 256
	maxWindowPages = 32
	maxRecords     = 128
	maxWindows     = 64
	maxBindings    = 512
	synthetic      = "synthetic"
	gateway        = "gateway"
	external       = "external"
)

// Input is a self-contained exercise. It never authorizes persistent writes.
type Input struct {
	Schema    string        `json:"schema"`
	Mode      string        `json:"mode"`
	Scope     catalog.Scope `json:"scope"`
	Connector string        `json:"connector"`
	At        time.Time     `json:"at"`
	KnownAt   time.Time     `json:"known_at"`
	Contract  Contract      `json:"contract"`
	Pages     []Receipt     `json:"pages"`
}

// Contract is supplied by the receiver. The two independent feeds use the
// same ordered schedule but do not share cursor or completeness state.
type Contract struct {
	Schema           string        `json:"schema"`
	Mode             string        `json:"mode"`
	Policy           ingest.Policy `json:"policy"`
	Inventory        Export        `json:"inventory"`
	InventoryKnownAt time.Time     `json:"inventory_known_at"`
	FirstStart       time.Time     `json:"first_start"`
	FirstEnd         time.Time     `json:"first_end"`
	PeriodSeconds    int           `json:"period_seconds"`
	MaxAgeSeconds    int           `json:"max_age_seconds"`
	Grants           []Grant       `json:"grants"`
}

type Grant struct {
	SourceID     string                  `json:"source_id"`
	AuthorityRef string                  `json:"authority_ref"`
	GrantRef     string                  `json:"grant_ref"`
	Window       catalog.Window          `json:"window"`
	Bindings     []ingest.IngressBinding `json:"bindings"`
}

// Delivery has no policy, inventory, receipt clock, result or authorization
// fields. An opaque grant reference cannot change the receiver's grant.
type Delivery struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	Pages  []Page `json:"pages"`
}

type Page struct {
	GrantRef       string `json:"grant_ref"`
	AuthorityRef   string `json:"authority_ref"`
	ProvenanceRef  string `json:"provenance_ref"`
	PreviousCursor string `json:"previous_cursor,omitempty"`
	Supersedes     string `json:"supersedes,omitempty"`
	Export         Export `json:"export"`
}

type Receipt struct {
	KnownAt time.Time `json:"known_at"`
	Page    Page      `json:"page"`
	// Local replay keys. Sender-supplied sequence numbers and digests are never accepted.
	sequence int
	digest   string
}

// Export is the native ingress full-export wire shape. Validation and
// observation identity come from ingest.Normalize, including after assembly.
type Export struct {
	Schema    string            `json:"schema"`
	TenantID  string            `json:"tenant_id"`
	Region    string            `json:"region"`
	SourceID  string            `json:"source_id"`
	Scope     ingest.Scope      `json:"scope"`
	DataClass string            `json:"data_class"`
	BatchID   string            `json:"batch_id"`
	Revision  string            `json:"source_revision"`
	Mode      string            `json:"mode"`
	Cursor    string            `json:"cursor,omitempty"`
	Page      ingest.Page       `json:"page"`
	StartedAt time.Time         `json:"started_at"`
	EndedAt   time.Time         `json:"ended_at"`
	Records   []json.RawMessage `json:"records"`
}

type Report struct {
	Schema    string           `json:"schema"`
	Mode      string           `json:"mode"`
	Trust     string           `json:"trust"`
	ReadOnly  bool             `json:"read_only"`
	Scope     catalog.Scope    `json:"scope"`
	Connector string           `json:"connector"`
	At        time.Time        `json:"at"`
	KnownAt   time.Time        `json:"known_at"`
	State     string           `json:"state"`
	Summary   Summary          `json:"summary"`
	Sources   []SourceStatus   `json:"sources"`
	Routes    []Route          `json:"routes"`
	Leads     []Lead           `json:"leads"`
	Gaps      []Gap            `json:"gaps"`
	Perimeter perimeter.Report `json:"perimeter"`
}

type Summary struct {
	Registered    int `json:"registered"`
	Confirmed     int `json:"confirmed"`
	Expected      int `json:"expected"`
	NeedsEvidence int `json:"needs_evidence"`
	Usable        int `json:"usable"`
	Stale         int `json:"stale"`
	Outstanding   int `json:"outstanding"`
	Unclaimed     int `json:"unclaimed"`
	Duplicates    int `json:"duplicates"`
	PendingPages  int `json:"pending_pages"`
}

// Cursor and FactsDigest describe the last complete prefix, including when
// the latest required window cannot supply fresh evidence.
type SourceStatus struct {
	Role         string    `json:"role"`
	SourceID     string    `json:"source_id"`
	AuthorityRef string    `json:"authority_ref"`
	State        string    `json:"state"`
	Cursor       string    `json:"cursor,omitempty"`
	BatchID      string    `json:"batch_id,omitempty"`
	Revision     string    `json:"revision,omitempty"`
	FactsDigest  string    `json:"facts_digest,omitempty"`
	StartedAt    time.Time `json:"started_at,omitzero"`
	EndedAt      time.Time `json:"ended_at,omitzero"`
	KnownAt      time.Time `json:"known_at,omitzero"`
	Usable       int       `json:"usable"`
	Stale        int       `json:"stale"`
	Outstanding  int       `json:"outstanding"`
	Unclaimed    int       `json:"unclaimed"`
	PendingPages int       `json:"pending_pages"`
}

type Route struct {
	ingest.IngressBinding
	Owner    string `json:"owner"`
	Assignee string `json:"assignee"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

type Lead struct {
	ingest.IngressBinding
	Owner       string    `json:"owner"`
	Provider    string    `json:"provider"`
	EvidenceRef string    `json:"evidence_ref"`
	ObservedAt  time.Time `json:"observed_at"`
}

type Gap struct {
	SourceID     string    `json:"source_id"`
	Reason       string    `json:"reason"`
	StartedAt    time.Time `json:"started_at"`
	EndedAt      time.Time `json:"ended_at"`
	MissingPages []int     `json:"missing_pages"`
}
