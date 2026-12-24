// Package provenance reconciles approved synthetic model inventories,
// external product statements and offline, independently signed build
// observations. A passing comparison grants no deployment authority.
package provenance

import (
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
)

const (
	InputSchema  = "catchclaw.provenance-input/v1"
	ReportSchema = "catchclaw.provenance/v1"
)

type Binding struct {
	catalog.Scope
	ingest.SupplyBinding
	Revision string `json:"revision"`
}

type Permit struct {
	Binding
	catalog.Window
	AuthorityRef string                 `json:"authority_ref"`
	EvidenceRef  string                 `json:"evidence_ref"`
	OwnerRef     string                 `json:"owner_ref"`
	Component    ingest.SupplyComponent `json:"component"`
	PURL         string                 `json:"purl"`
	Digest       string                 `json:"digest"`
	Advisory     string                 `json:"advisory"`
}

type Export struct {
	Binding
	ID           string          `json:"id"`
	Role         string          `json:"role"`
	AuthorityRef string          `json:"authority_ref"`
	EvidenceRef  string          `json:"evidence_ref"`
	At           time.Time       `json:"at"`
	KnownAt      time.Time       `json:"known_at"`
	Data         json.RawMessage `json:"data"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	Binding
	At      time.Time `json:"at"`
	KnownAt time.Time `json:"known_at"`
	Permit  Permit    `json:"permit"`
	Exports []Export  `json:"exports"`
	Proof   *Proof    `json:"proof,omitempty"`
}

// Receipt pins an independently verified statement to a deployment. The
// trusted key, builder and permitted build process come from the verifier,
// never from this document. All time constraints are in the signed body.
type Receipt struct {
	Binding
	Schema          string                 `json:"schema"`
	EvidenceRef     string                 `json:"evidence_ref"`
	PermitRef       string                 `json:"permit_ref"`
	SourceRef       string                 `json:"source_ref"`
	SourceID        string                 `json:"source_id"`
	SourceAuthority string                 `json:"source_authority"`
	Component       ingest.SupplyComponent `json:"component"`
	PermitAuthority string                 `json:"permit_authority"`
	PURL            string                 `json:"purl"`
	Digest          string                 `json:"digest"`
	StatementDigest string                 `json:"statement_digest"`
	IssuedAt        time.Time              `json:"issued_at"`
	ExpiresAt       time.Time              `json:"expires_at"`
}

type Proof struct {
	Receipt
	KnownAt   time.Time             `json:"known_at"`
	Signature *acceptance.Signature `json:"signature,omitempty"`
}

type Summary struct {
	Packages   int `json:"packages"`
	Datasets   int `json:"datasets"`
	Aligned    int `json:"aligned"`
	Conflicts  int `json:"conflicts"`
	Subjects   int `json:"subjects"`
	Matched    int `json:"matched"`
	Products   int `json:"products"`
	Verified   int `json:"verified"`
	Pending    int `json:"pending"`
	Violations int `json:"violations"`
}

type Finding struct {
	Rule     string       `json:"rule"`
	Decision string       `json:"decision"`
	Reasons  []string     `json:"reasons"`
	Headline catalog.Text `json:"headline"`
	Action   catalog.Text `json:"action"`
	Evidence []string     `json:"evidence"`
}

type Component struct {
	PURL    string   `json:"purl"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Digest  string   `json:"digest"`
	State   string   `json:"state"`
	Origins []string `json:"origins"`
	Aliases []string `json:"aliases"`
	Digests []string `json:"digests"`
}

type Subject struct {
	acceptance.StatementSubject
	Matched bool `json:"matched"`
}

type Build struct {
	Builder         string                        `json:"builder"`
	BuildType       string                        `json:"build_type"`
	PredicateType   string                        `json:"predicate_type"`
	StatementDigest string                        `json:"statement_digest"`
	Signature       string                        `json:"signature"`
	Materials       []acceptance.StatementSubject `json:"materials"`
}

type Source struct {
	ID           string    `json:"id"`
	Role         string    `json:"role"`
	AuthorityRef string    `json:"authority_ref"`
	EvidenceRef  string    `json:"evidence_ref"`
	At           time.Time `json:"at"`
	KnownAt      time.Time `json:"known_at"`
	Digest       string    `json:"digest"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	Binding
	At         time.Time                     `json:"at"`
	KnownAt    time.Time                     `json:"known_at"`
	OwnerRef   string                        `json:"owner_ref"`
	Artifact   acceptance.Release            `json:"artifact"`
	Summary    Summary                       `json:"summary"`
	Findings   []Finding                     `json:"findings"`
	Sources    []Source                      `json:"sources"`
	Packages   []acceptance.SPDXPackage      `json:"packages"`
	Datasets   []acceptance.ModelDataset     `json:"datasets"`
	Components []Component                   `json:"components"`
	Subjects   []Subject                     `json:"subjects"`
	Products   []acceptance.ProductStatement `json:"products"`
	Build      Build                         `json:"build"`
}
