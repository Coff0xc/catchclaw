// Package portable projects two bounded synthetic export profiles into
// reviewable candidates. It neither collects data nor promotes a candidate
// into a catalog registration, a policy decision or a business outcome.
package portable

import (
	_ "embed"
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

const (
	InputSchema      = "catchclaw.portable-input/v1"
	ReportSchema     = "catchclaw.portable/v1"
	CycloneDXProfile = "cyclonedx-1.6/v1"
	OTLPProfile      = "otlp-trace-json/v1"
)

//go:embed sample.json
var sample string

// Sample returns an independent, synthetic and offline exercise.
func Sample() []byte { return []byte(sample) }

// Export is the local envelope around an inventory or trace payload.
// Data can contain sensitive values and must never be returned or persisted.
type Export struct {
	ID      string          `json:"id"`
	Profile string          `json:"profile"`
	KnownAt time.Time       `json:"known_at"`
	Data    json.RawMessage `json:"data"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At          time.Time `json:"at"`
	KnownAt     time.Time `json:"known_at"`
	Exports     []Export  `json:"exports"`
	TraceReview *bool     `json:"trace_review,omitempty"`
}

// Candidate is an allowlisted projection, not a copy of the original record.
// "mapped" only asserts an exact catalog binding in the selected snapshot.
type Candidate struct {
	ID          string    `json:"id"`
	Level       string    `json:"level"`
	Kind        string    `json:"kind"`
	FromRef     string    `json:"from_ref"`
	ToRef       string    `json:"to_ref,omitempty"`
	FromAssetID string    `json:"from_asset_id,omitempty"`
	ToAssetID   string    `json:"to_asset_id,omitempty"`
	Version     string    `json:"version,omitempty"`
	State       string    `json:"state"`
	Reason      string    `json:"reason"`
	At          time.Time `json:"at"`
	EndAt       time.Time `json:"end_at,omitzero"`
	KnownAt     time.Time `json:"known_at"`
	Evidence    []string  `json:"evidence"`
}

type Summary struct {
	Inventory       int `json:"inventory"`
	Dependencies    int `json:"dependencies"`
	Calls           int `json:"calls"`
	Mapped          int `json:"mapped"`
	Pending         int `json:"pending"`
	Duplicates      int `json:"duplicates"`
	UnknownVersions int `json:"unknown_versions"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At            time.Time      `json:"at"`
	KnownAt       time.Time      `json:"known_at"`
	Profiles      []string       `json:"profiles"`
	Summary       Summary        `json:"summary"`
	Candidates    []Candidate    `json:"candidates"`
	TraceCoverage *TraceCoverage `json:"trace_coverage,omitempty"`
}

// Evaluate keeps every candidate pending when no catalog is available.
func Evaluate(raw []byte) (Report, error) { return evaluate(raw, nil) }

// EvaluateWithCatalog accepts a trusted, in-memory catalog.Evaluate result.
// The caller must replace this projection when that snapshot changes.
func EvaluateWithCatalog(raw []byte, assets catalog.Report) (Report, error) {
	return evaluate(raw, &assets)
}
