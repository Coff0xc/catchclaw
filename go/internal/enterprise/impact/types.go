// Package impact checks explicit, time-bounded links between two independently
// evaluated reports. A verified link never establishes the cause of an event.
package impact

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
)

const (
	InputSchema  = "catchclaw.impact-input/v1"
	ReportSchema = "catchclaw.impact/v1"
)

// Source pins a catalog collector and its independently declared authority.
type Source struct {
	SourceID  string `json:"source_id"`
	Connector string `json:"connector"`
	Authority string `json:"authority"`
}

type Authority struct {
	SourceID     string `json:"source_id"`
	AuthorityRef string `json:"authority_ref"`
}

type Permit struct {
	catalog.Window
	EvidenceRef   string           `json:"evidence_ref"`
	AuthorityRef  string           `json:"authority_ref"`
	DeploymentID  string           `json:"deployment_id"`
	Deployment    catalog.Endpoint `json:"deployment"`
	Inventory     Source           `json:"inventory"`
	Runtime       Source           `json:"runtime"`
	Authorization Authority        `json:"authorization"`
	Delegation    Authority        `json:"delegation"`
}

// Proof names an exact citation, not a time range or a display name.
type Proof struct {
	delegation.Event
	AuthorityRef string `json:"authority_ref"`
}

type Receipt struct {
	Proof
	ReceiptID string `json:"receipt_id"`
	Outcome   string `json:"outcome"`
}

type Transfer struct {
	Proof
	TransferID  string `json:"transfer_id"`
	Outcome     string `json:"outcome"`
	Destination string `json:"destination"`
	DataClass   string `json:"data_class"`
}

type Claim struct {
	AgentID     string                `json:"agent_id"`
	Actor       catalog.Endpoint      `json:"actor"`
	RuntimeRef  string                `json:"runtime_ref"`
	TaskID      string                `json:"task_id"`
	OperationID string                `json:"operation_id"`
	CallID      string                `json:"call_id"`
	GrantID     string                `json:"grant_id"`
	Permission  delegation.Permission `json:"permission"`
	Call        Proof                 `json:"call"`
	Receipt     *Receipt              `json:"receipt,omitempty"`
	Transfer    *Transfer             `json:"transfer,omitempty"`
}

// A correction replaces its entire mapping. An unbind is a tombstone.
type Change struct {
	ID          string    `json:"id"`
	Revision    int       `json:"revision"`
	KnownAt     time.Time `json:"known_at"`
	EvidenceRef string    `json:"evidence_ref"`
	Action      string    `json:"action"`
	Claim       *Claim    `json:"claim,omitempty"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	delegation.Scope
	At       time.Time `json:"at"`
	KnownAt  time.Time `json:"known_at"`
	Permit   Permit    `json:"permit"`
	Mappings []Change  `json:"mappings"`
}

type Summary struct {
	Configured int `json:"configured"`
	Observed   int `json:"observed"`
	Called     int `json:"called"`
	Linked     int `json:"linked"`
	Effects    int `json:"effects"`
	Delivered  int `json:"delivered"`
	Pending    int `json:"pending"`
}

// Configured and Called reflect the catalog even after a cross-report
// mapping is withdrawn. Only verified links contribute outcome counts.
type Agent struct {
	AgentID    string   `json:"agent_id"`
	AgentKey   string   `json:"agent_key"`
	Configured bool     `json:"configured"`
	Called     int      `json:"called"`
	Linked     int      `json:"linked"`
	Effects    int      `json:"effects"`
	Delivered  int      `json:"delivered"`
	Evidence   []string `json:"evidence"`
}

type Link struct {
	ID            string    `json:"id"`
	MappingID     string    `json:"mapping_id"`
	Revision      int       `json:"revision"`
	AgentID       string    `json:"agent_id"`
	AgentKey      string    `json:"agent_key"`
	DeploymentID  string    `json:"deployment_id"`
	DeploymentKey string    `json:"deployment_key"`
	RelationID    string    `json:"relation_id"`
	FindingID     string    `json:"finding_id"`
	TaskID        string    `json:"task_id"`
	OperationID   string    `json:"operation_id"`
	CallID        string    `json:"call_id"`
	Actor         string    `json:"actor"`
	Tool          string    `json:"tool"`
	Target        string    `json:"target"`
	At            time.Time `json:"at"`
	Effect        string    `json:"effect"`
	ReceiptID     string    `json:"receipt_id,omitempty"`
	Transfer      string    `json:"transfer"`
	TransferID    string    `json:"transfer_id,omitempty"`
	Destination   string    `json:"destination,omitempty"`
	DataClass     string    `json:"data_class,omitempty"`
	Evidence      []string  `json:"evidence"`
}

type Gap struct {
	MappingID string       `json:"mapping_id,omitempty"`
	AgentID   string       `json:"agent_id,omitempty"`
	Reason    string       `json:"reason"`
	Action    catalog.Text `json:"action"`
	Evidence  []string     `json:"evidence"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	delegation.Scope
	At               time.Time `json:"at"`
	KnownAt          time.Time `json:"known_at"`
	DeploymentID     string    `json:"deployment_id"`
	DeploymentKey    string    `json:"deployment_key"`
	CatalogDigest    string    `json:"catalog_digest"`
	DelegationDigest string    `json:"delegation_digest"`
	Summary          Summary   `json:"summary"`
	Agents           []Agent   `json:"agents"`
	Links            []Link    `json:"links"`
	Gaps             []Gap     `json:"gaps"`
}
