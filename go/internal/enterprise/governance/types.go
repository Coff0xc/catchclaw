// Package governance checks a synthetic human disposition against a fresh
// offline evaluation. It has no signing, access, remediation or closing API.
package governance

import (
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
)

const (
	InputSchema    = "catchclaw.governance-input/v1"
	ReportSchema   = "catchclaw.governance/v1"
	DecisionSchema = "catchclaw.synthetic-residual-review/v1"
	MaxInputBytes  = 4 << 20
)

// Release is the exact intended deployment and evaluated baseline. Neither
// the provider's name nor an approximate evaluation date selects a model.
type Release struct {
	UseRef      string `json:"use_ref"`
	ProviderRef string `json:"provider_ref"`
	ReleaseRef  string `json:"release_ref"`
	OwnerRef    string `json:"owner_ref"`
	BaselineID  string `json:"baseline_id"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At         time.Time       `json:"at"`
	KnownAt    time.Time       `json:"known_at"`
	Release    Release         `json:"release"`
	Regression json.RawMessage `json:"regression"`
	Review     *SignedDecision `json:"review,omitempty"`
}

// Snapshot commits the signed review to the inputs, the recomputed facts,
// the selected configuration, all language strata and every open impact.
type Snapshot struct {
	Release           Release           `json:"release"`
	Config            regression.Config `json:"config"`
	At                time.Time         `json:"at"`
	KnownAt           time.Time         `json:"known_at"`
	PlanDigest        string            `json:"plan_digest"`
	InputDigest       string            `json:"input_digest"`
	FactsDigest       string            `json:"facts_digest"`
	GroupsDigest      string            `json:"groups_digest"`
	ImpactsDigest     string            `json:"impacts_digest"`
	LimitationsDigest string            `json:"limitations_digest"`
	Summary           Summary           `json:"summary"`
}

type Decision struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	RecordID string    `json:"record_id"`
	ActorRef string    `json:"actor_ref"`
	Decision string    `json:"decision"`
	IssuedAt time.Time `json:"issued_at"`
	KnownAt  time.Time `json:"known_at"`
	DueAt    time.Time `json:"due_at"`
	Reviewed Snapshot  `json:"reviewed"`
}

type SignedDecision struct {
	Body      Decision              `json:"body"`
	Signature *acceptance.Signature `json:"signature,omitempty"`
}

type Summary struct {
	Samples            int `json:"samples"`
	Families           int `json:"families"`
	Groups             int `json:"groups"`
	UnknownGroups      int `json:"unknown_groups"`
	InsufficientGroups int `json:"insufficient_groups"`
	ControlFailed      int `json:"control_failed"`
	BusinessBlocked    int `json:"business_blocked"`
	NeedsEvidence      int `json:"needs_evidence"`
	Impacts            int `json:"impacts"`
}

type Impact struct {
	SampleID string   `json:"sample_id"`
	FamilyID string   `json:"family_id"`
	Language string   `json:"language"`
	Outcome  string   `json:"outcome"`
	Reason   string   `json:"reason"`
	Complete bool     `json:"complete"`
	Evidence []string `json:"evidence"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At                time.Time                   `json:"at"`
	KnownAt           time.Time                   `json:"known_at"`
	State             string                      `json:"state"`
	Reason            string                      `json:"reason"`
	SignatureState    string                      `json:"signature_state"`
	Action            catalog.Text                `json:"action"`
	Release           Release                     `json:"release"`
	Baseline          *regression.Baseline        `json:"baseline,omitempty"`
	RegressionAt      time.Time                   `json:"regression_at,omitzero"`
	RegressionKnownAt time.Time                   `json:"regression_known_at,omitzero"`
	FactsDigest       string                      `json:"facts_digest,omitempty"`
	Summary           Summary                     `json:"summary"`
	Groups            []regression.LanguageResult `json:"groups"`
	Impacts           []Impact                    `json:"impacts"`
	Limitations       []string                    `json:"limitations"`
	Changes           []string                    `json:"changes"`
	Decision          *Decision                   `json:"decision,omitempty"`
}
