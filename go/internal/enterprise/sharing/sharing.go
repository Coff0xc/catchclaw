// Package sharing reconciles an authorized synthetic SaaS sharing review.
// Configuration, use, transfer and content classification are independent
// evidence levels. Nothing in this package connects to a service.
package sharing

import (
	_ "embed"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

const (
	InputSchema  = "catchclaw.sharing-input/v1"
	ReportSchema = "catchclaw.sharing/v1"
)

//go:embed sample.json
var sample string

func Sample() []byte { return []byte(sample) }

// Target pins all three connector-local incarnations. Every source attests
// this exact tuple. Similar names and later replacements cannot substitute.
type Target struct {
	Asset   catalog.Endpoint `json:"asset"`
	Actor   catalog.Endpoint `json:"actor"`
	Service catalog.Endpoint `json:"service"`
}

type Review struct {
	ID               string `json:"id"`
	AssetID          string `json:"asset_id"`
	ActorID          string `json:"actor_id"`
	ServiceID        string `json:"service_id"`
	OperationRef     string `json:"operation_ref"`
	AuthorizationRef string `json:"authorization_ref"`
	AllowedAudience  string `json:"allowed_audience"`
	Target
	catalog.Window
}

// Each registered source has one role. State, references and time fields
// are validated for that role before any evidence is joined.
type Receipt struct {
	catalog.Scope
	DataClass    string `json:"data_class"`
	CaseID       string `json:"case_id"`
	SourceID     string `json:"source_id"`
	OperationRef string `json:"operation_ref"`
	Target
	At          time.Time `json:"at"`
	KnownAt     time.Time `json:"known_at"`
	Evidence    string    `json:"evidence"`
	State       string    `json:"state"`
	ValidUntil  time.Time `json:"valid_until,omitzero"`
	AuditRef    string    `json:"audit_ref,omitempty"`
	TransferRef string    `json:"transfer_ref,omitempty"`
	ContentRef  string    `json:"content_ref,omitempty"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At       time.Time        `json:"at"`
	KnownAt  time.Time        `json:"known_at"`
	Registry catalog.Input    `json:"registry"`
	Reviews  []Review         `json:"reviews"`
	Sources  []catalog.Source `json:"sources"`
	Receipts []Receipt        `json:"receipts"`
}

type Summary struct {
	Registered  int `json:"registered"`
	Risks       int `json:"risks"`
	Pending     int `json:"pending"`
	Expected    int `json:"expected"`
	External    int `json:"external"`
	Accessed    int `json:"accessed"`
	Unapproved  int `json:"unapproved"`
	Transferred int `json:"transferred"`
	Classified  int `json:"classified"`
	Conflicts   int `json:"conflicts"`
}

type Citation struct {
	Role     string    `json:"role"`
	SourceID string    `json:"source_id"`
	Evidence string    `json:"evidence"`
	At       time.Time `json:"at"`
	KnownAt  time.Time `json:"known_at"`
}

type Finding struct {
	ID              string       `json:"id"`
	CaseID          string       `json:"case_id"`
	AssetID         string       `json:"asset_id"`
	Kind            string       `json:"kind"`
	Owner           string       `json:"owner,omitempty"`
	ActorID         string       `json:"actor_id,omitempty"`
	ActorKind       string       `json:"actor_kind,omitempty"`
	ServiceID       string       `json:"service_id,omitempty"`
	OperationRef    string       `json:"operation_ref,omitempty"`
	AllowedAudience string       `json:"allowed_audience,omitempty"`
	ContentRef      string       `json:"content_ref,omitempty"`
	At              time.Time    `json:"at"`
	Decision        string       `json:"decision"`
	Severity        string       `json:"severity"`
	Reason          string       `json:"reason"`
	Title           catalog.Text `json:"title"`
	Action          catalog.Text `json:"action"`
	Exposure        string       `json:"exposure"`
	Access          string       `json:"access"`
	Service         string       `json:"service"`
	Transfer        string       `json:"transfer"`
	Classification  string       `json:"classification"`
	RiskReasons     []string     `json:"risk_reasons"`
	Gaps            []string     `json:"gaps"`
	Evidence        []string     `json:"evidence"`
	Trail           []Citation   `json:"trail"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At       time.Time `json:"at"`
	KnownAt  time.Time `json:"known_at"`
	Summary  Summary   `json:"summary"`
	Findings []Finding `json:"findings"`
}
