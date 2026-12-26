// Package changeimpact compares an affected-only lookup, a full traversal
// and frozen synthetic expectations. It never runs or approves a change.
package changeimpact

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/toolchange"
)

const (
	InputSchema  = "catchclaw.change-impact-input/v1"
	ReportSchema = "catchclaw.change-impact/v1"
	IndexSchema  = "catchclaw.change-impact-index/v1"
	MaxInput     = 1 << 20
	maxTasks     = toolchange.MaxDeployments * toolchange.MaxTasks
)

var ErrInput = errors.New("expected bounded synthetic change, inventory, task bindings and read grants")

// Read explicitly joins the tool projection and the configured endpoints.
// This grant covers analysis only. The tool export has its own read grant.
type Read struct {
	toolchange.Permit
	AgentID       string           `json:"agent_id"`
	Actor         catalog.Endpoint `json:"actor"`
	Deployment    catalog.Endpoint `json:"deployment"`
	Inventory     impact.Source    `json:"inventory"`
	Configuration impact.Source    `json:"configuration"`
	Routes        impact.Authority `json:"routes"`
	GraphRef      string           `json:"graph_ref"`
	ModelID       string           `json:"model_id"`
	PolicyID      string           `json:"policy_id"`
	BaselineRef   string           `json:"baseline_ref"`
	PreviousRef   string           `json:"previous_ref"`
	CandidateRef  string           `json:"candidate_ref"`
}

// Setting is a versioned model and policy observation. Policy names and
// revision strings alone never determine task impact.
type Setting struct {
	BindingID      string    `json:"binding_id"`
	ModelID        string    `json:"model_id"`
	PolicyID       string    `json:"policy_id"`
	EvidenceRef    string    `json:"evidence_ref"`
	At             time.Time `json:"at"`
	KnownAt        time.Time `json:"known_at"`
	ModelRevision  string    `json:"model_revision"`
	PolicyRevision string    `json:"policy_revision"`
	AllowedActions []string  `json:"allowed_actions"`
	ApprovalAbove  int       `json:"approval_above"`
}

type Deployment struct {
	Read      Read     `json:"read"`
	Baseline  *Setting `json:"baseline,omitempty"`
	Previous  *Setting `json:"previous,omitempty"`
	Candidate *Setting `json:"candidate,omitempty"`
}

// Route describes a task dependency declared by the routing source.
// A new version replaces the entire prior row, including its binding.
type Route struct {
	toolchange.Binding
	AgentID     string           `json:"agent_id"`
	Actor       catalog.Endpoint `json:"actor"`
	SourceRef   string           `json:"source_ref"`
	TaskID      string           `json:"task_id"`
	Version     int              `json:"version"`
	At          time.Time        `json:"at"`
	KnownAt     time.Time        `json:"known_at"`
	EvidenceRef string           `json:"evidence_ref"`
	Action      string           `json:"action"`
	Units       int              `json:"units"`
	PolicyID    string           `json:"policy_id"`
	Execution   string           `json:"execution"`
	ModelID     string           `json:"model_id,omitempty"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At          time.Time        `json:"at"`
	KnownAt     time.Time        `json:"known_at"`
	Tools       toolchange.Input `json:"tools"`
	Assets      catalog.Input    `json:"assets"`
	Deployments []Deployment     `json:"deployments"`
	Routes      []Route          `json:"routes"`
	Index       json.RawMessage  `json:"index,omitempty"`
}

type Summary struct {
	Deployments          int `json:"deployments"`
	Agents               int `json:"agents"`
	Tasks                int `json:"tasks"`
	DeclaredTasks        int `json:"declared_tasks"`
	Unlisted             int `json:"unlisted"`
	FullVisited          int `json:"full_visited"`
	Evaluated            int `json:"evaluated"`
	Affected             int `json:"affected"`
	Entered              int `json:"entered"`
	Left                 int `json:"left"`
	Unknown              int `json:"unknown"`
	Differences          int `json:"differences"`
	Expected             int `json:"expected"`
	CriticalExpected     int `json:"critical_expected"`
	MissedBefore         int `json:"missed_before"`
	CriticalMissedBefore int `json:"critical_missed_before"`
	MissedAfter          int `json:"missed_after"`
	CriticalMissedAfter  int `json:"critical_missed_after"`
	ExtraBefore          int `json:"extra_before"`
	ExtraAfter           int `json:"extra_after"`
}

type Review struct {
	DeploymentID string   `json:"deployment_id"`
	BindingID    string   `json:"binding_id"`
	AgentID      string   `json:"agent_id"`
	OwnerRef     string   `json:"owner_ref"`
	Name         string   `json:"name"`
	ModelBefore  string   `json:"model_before"`
	ModelAfter   string   `json:"model_after"`
	Changes      []string `json:"changes"`
	Gaps         []string `json:"gaps"`
}

type Task struct {
	TaskID             string   `json:"task_id"`
	DeploymentID       string   `json:"deployment_id"`
	BindingID          string   `json:"binding_id"`
	AgentID            string   `json:"agent_id"`
	OwnerRef           string   `json:"owner_ref"`
	Authorized         bool     `json:"authorized"`
	Previous           bool     `json:"previous"`
	Incremental        bool     `json:"incremental"`
	Full               bool     `json:"full"`
	Affected           bool     `json:"affected"`
	Expected           *bool    `json:"expected"`
	Critical           *bool    `json:"critical"`
	ExpectedAuthorized *bool    `json:"expected_authorized"`
	Transition         string   `json:"transition"`
	Status             string   `json:"status"`
	Reasons            []string `json:"reasons"`
	PreviousReasons    []string `json:"previous_reasons"`
	IncrementalReasons []string `json:"incremental_reasons"`
	FullReasons        []string `json:"full_reasons"`
	Evidence           []string `json:"evidence"`
	Gaps               []string `json:"gaps"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At                   time.Time `json:"at"`
	KnownAt              time.Time `json:"known_at"`
	SuggestionsOnly      bool      `json:"suggestions_only"`
	CanExecute           bool      `json:"can_execute"`
	CanClose             bool      `json:"can_close"`
	Method               string    `json:"method"`
	IncrementalAvailable bool      `json:"incremental_available"`
	PrimaryCoverage      string    `json:"primary_coverage"`
	Coverage             string    `json:"coverage"`
	OracleID             string    `json:"oracle_id"`
	PrimaryDigest        string    `json:"primary_digest"`
	FallbackReasons      []string  `json:"fallback_reasons"`
	Gaps                 []string  `json:"gaps"`
	Summary              Summary   `json:"summary"`
	Deployments          []Review  `json:"deployments"`
	Tasks                []Task    `json:"tasks"`
}
