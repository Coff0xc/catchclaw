// Package caseimpact checks whether an authorized deployment impact can
// also be shown on a specific, independently observed case. No association
// establishes causation, proves a loss or changes the source case.
package caseimpact

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
)

const (
	InputSchema  = "catchclaw.case-impact-input/v1"
	ReportSchema = "catchclaw.case-impact/v1"
	MaxCases     = 32
	MaxWitnesses = 1024
)

// Selection pins the exact current case, including all its evidence. The
// case ID already includes tenant, region, environment, connector and the
// full route or publisher, product, origin, deployment, slot and advisory.
type Selection struct {
	CaseID          string           `json:"case_id"`
	CaseDigest      string           `json:"case_digest"`
	AssetID         string           `json:"asset_id"`
	AssetEvidence   string           `json:"asset_evidence_ref"`
	AssetAuthority  string           `json:"asset_authority_ref"`
	Endpoint        catalog.Endpoint `json:"endpoint"`
	Connector       string           `json:"connector"`
	LocalDeployment string           `json:"local_deployment"`
	RouteRef        string           `json:"route_ref,omitempty"`
	DependencyID    string           `json:"dependency_id,omitempty"`
	AdvisoryID      string           `json:"advisory_id,omitempty"`
	SourceID        string           `json:"source_id"`
	SourceRunRef    string           `json:"source_run_ref"`
	ObservationRef  string           `json:"observation_ref"`
	Revision        string           `json:"revision"`
	Version         string           `json:"version,omitempty"`
}

// Anchor is built only from the current, validated case and an active
// catalog link. It cannot be supplied as the result of a client-side join.
type Anchor struct {
	Selection
	Scope                               catalog.Scope
	Kind, OwnerRef, Artifact            string
	At, KnownAt, ObservedAt, FreshUntil time.Time
	Authorities, SourceIDs, References  []string
	Conflict                            bool
}

type Backend struct {
	DeploymentID  string           `json:"deployment_id"`
	DeploymentKey string           `json:"deployment_key"`
	Deployment    catalog.Endpoint `json:"deployment"`
}

// Approval permits only the named case, destination, independent
// attestor and window. It does not itself prove that any call used them.
type Approval struct {
	catalog.Window
	Backend
	Selection
	MappingRef   string        `json:"mapping_ref"`
	AuthorityRef string        `json:"authority_ref"`
	EvidenceRef  string        `json:"evidence_ref"`
	Attestor     impact.Source `json:"attestor"`
}

// Witness identifies a routed request or the running component observed
// at invocation time. The original impact engine validates the grant,
// operation, ledger and transfer independently.
type Witness struct {
	catalog.Scope
	Backend
	delegation.Event
	PermitRef       string `json:"permit_ref"`
	Connector       string `json:"connector"`
	AuthorityRef    string `json:"authority_ref"`
	CaseID          string `json:"case_id"`
	LocalDeployment string `json:"local_deployment"`
	BindingID       string `json:"binding_id"`
	RouteRef        string `json:"route_ref,omitempty"`
	DependencyID    string `json:"dependency_id,omitempty"`
	Revision        string `json:"revision"`
	Version         string `json:"version,omitempty"`
	AgentID         string `json:"agent_id"`
	TaskID          string `json:"task_id"`
	OperationID     string `json:"operation_id"`
	CallID          string `json:"call_id"`
	GrantID         string `json:"grant_id"`
	Tool            string `json:"tool"`
	Target          string `json:"target"`
	MappingID       string `json:"mapping_id"`
	MappingRevision int    `json:"mapping_revision"`
	RuntimeRef      string `json:"runtime_ref"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At        time.Time    `json:"at"`
	KnownAt   time.Time    `json:"known_at"`
	Mapping   impact.Input `json:"mapping"`
	Approvals []Approval   `json:"approvals"`
	Witnesses []Witness    `json:"witnesses"`
}

type View struct {
	CaseDigest   string         `json:"case_digest"`
	CaseID       string         `json:"case_id"`
	Kind         string         `json:"kind"`
	AssetID      string         `json:"asset_id"`
	OwnerRef     string         `json:"owner_ref"`
	DeploymentID string         `json:"deployment_id"`
	At           time.Time      `json:"at"`
	KnownAt      time.Time      `json:"known_at"`
	Artifact     string         `json:"artifact"`
	CaseAt       time.Time      `json:"case_at"`
	CaseKnownAt  time.Time      `json:"case_known_at"`
	ObservedAt   time.Time      `json:"observed_at,omitzero"`
	Revision     string         `json:"revision"`
	Version      string         `json:"version,omitempty"`
	State        string         `json:"state"`
	Summary      impact.Summary `json:"summary"`
	Agents       []impact.Agent `json:"agents"`
	Links        []impact.Link  `json:"links"`
	Gaps         []impact.Gap   `json:"gaps"`
	Evidence     []string       `json:"evidence"`
	Next         catalog.Text   `json:"next"`
}

type Report struct {
	Schema string `json:"schema"`
	catalog.Scope
	At      time.Time `json:"at"`
	KnownAt time.Time `json:"known_at"`
	Cases   []View    `json:"cases"`
}
