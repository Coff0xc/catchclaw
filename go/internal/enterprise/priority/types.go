// Package priority orders follow-up work without changing the underlying
// findings. The caller derives anchors from accepted reports. No field in an
// uploaded business context can supply an outcome, owner or risk decision.
package priority

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

const (
	InputSchema  = "catchclaw.impact-priority/v1"
	ReportSchema = "catchclaw.impact-priority-report/v1"
	MaxCases     = 1024
)

// Binding commits to the full scoped case identity and history. A missing
// runtime version remains empty even if a repair once targeted a version.
type Binding struct {
	CaseID       string `json:"case_id"`
	CaseDigest   string `json:"case_digest"`
	Connector    string `json:"connector"`
	DeploymentID string `json:"deployment_id"`
	Revision     string `json:"revision"`
	Version      string `json:"version"`
	Round        uint64 `json:"round"`
}

// Anchor is never decoded from the submitted context. EffectRefs refer only
// to observed ledger consequences attributed to a supported violation.
type Anchor struct {
	Binding
	Scope                      catalog.Scope
	At, KnownAt                time.Time
	Kind, Subject, Owner, Risk string
	Reopened, Review, Conflict bool
	EffectRefs                 []string
	Reserved                   []string
}

type Input struct {
	Schema   string        `json:"schema"`
	Mode     string        `json:"mode"`
	Scope    catalog.Scope `json:"scope"`
	At       time.Time     `json:"at"`
	KnownAt  time.Time     `json:"known_at"`
	Contexts []Context     `json:"contexts"`
}

type Context struct {
	Binding     Binding        `json:"binding"`
	Window      catalog.Window `json:"window"`
	Source      Source         `json:"source"`
	Sensitivity string         `json:"sensitivity"`
	Criticality string         `json:"criticality"`
	Control     *Control       `json:"control,omitempty"`
}

type Source struct {
	ID        string `json:"source_id"`
	Authority string `json:"authority_ref"`
	Evidence  string `json:"evidence_ref"`
}

// A proposed control and an independent readback are separate observations.
// The latter must identify the exact claim and the same immutable binding.
type Control struct {
	ID       string         `json:"control_id"`
	Binding  Binding        `json:"binding"`
	Source   Source         `json:"source"`
	Window   catalog.Window `json:"window"`
	Readback *Readback      `json:"readback,omitempty"`
}

type Readback struct {
	ControlID string         `json:"control_id"`
	ClaimRef  string         `json:"claim_ref"`
	Binding   Binding        `json:"binding"`
	Source    Source         `json:"source"`
	Window    catalog.Window `json:"window"`
	State     string         `json:"state"`
}

type Report struct {
	Schema    string        `json:"schema"`
	Mode      string        `json:"mode"`
	Scope     catalog.Scope `json:"scope"`
	At        time.Time     `json:"at"`
	KnownAt   time.Time     `json:"known_at"`
	Decisions []Decision    `json:"decisions"`
}

type Decision struct {
	CaseID       string   `json:"case_id"`
	Kind         string   `json:"kind"`
	Subject      string   `json:"subject"`
	Owner        string   `json:"owner"`
	Risk         string   `json:"risk"`
	Consequence  string   `json:"consequence"`
	Sensitivity  string   `json:"sensitivity"`
	Criticality  string   `json:"criticality"`
	Control      string   `json:"control"`
	Lane         string   `json:"lane"`
	Rank         int      `json:"rank"`
	Reasons      []string `json:"reasons"`
	Gaps         []string `json:"gaps"`
	EvidenceRefs []string `json:"evidence_refs"`
}
