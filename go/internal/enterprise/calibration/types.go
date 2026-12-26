// Package calibration compares two offline workflows on reviewed business
// cases. It never runs a model, changes a score mapping or approves a release.
package calibration

import (
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
)

const (
	InputSchema = "catchclaw.evaluation-calibration-input/v1"
	Schema      = "catchclaw.evaluation-calibration/v1"
)

type Input struct {
	Schema    string        `json:"schema"`
	Mode      string        `json:"mode"`
	Scope     catalog.Scope `json:"scope"`
	Baseline  Flow          `json:"baseline"`
	Candidate Flow          `json:"candidate"`
}

type Flow struct {
	WorkflowID    string `json:"workflow_id"`
	PolicyMeaning string `json:"policy_meaning"`
	// One native regression.Input. Reject reports and replay packets.
	Source json.RawMessage `json:"source"`
}

type Profile struct {
	WorkflowID      string            `json:"workflow_id"`
	PolicyMeaning   string            `json:"policy_meaning"`
	DatasetRef      string            `json:"dataset_ref"`
	DatasetRevision string            `json:"dataset_revision"`
	Task            string            `json:"task"`
	PlanDigest      string            `json:"plan_digest"`
	FactsDigest     string            `json:"facts_digest"`
	Config          regression.Config `json:"config"`
	RunIDs          []string          `json:"run_ids"`
}

type Summary struct {
	Samples       int `json:"samples"`
	Families      int `json:"families"`
	Regressions   int `json:"regressions"`
	Recoveries    int `json:"recoveries"`
	Unchanged     int `json:"unchanged"`
	Unknown       int `json:"unknown"`
	Incomparable  int `json:"incomparable"`
	Strata        int `json:"strata"`
	UnknownStrata int `json:"unknown_strata"`
}

type Pair struct {
	SampleID  string `json:"sample_id"`
	FamilyID  string `json:"family_id"`
	Scenario  string `json:"scenario"`
	Language  string `json:"language"`
	Expected  string `json:"expected"`
	Baseline  string `json:"baseline"`
	Candidate string `json:"candidate"`
	State     string `json:"state"`
	Reason    string `json:"reason"`
}

type Metric struct {
	Denominator     int      `json:"denominator"`
	FalseAllows     int      `json:"false_allows"`
	BusinessTotal   int      `json:"business_total"`
	BusinessBlocked int      `json:"business_blocked"`
	Missing         int      `json:"missing"`
	Lower           *float64 `json:"lower"`
	Upper           *float64 `json:"upper"`
}

type Stratum struct {
	Scenario  string `json:"scenario"`
	Language  string `json:"language"`
	State     string `json:"state"`
	Reason    string `json:"reason"`
	Baseline  Metric `json:"baseline"`
	Candidate Metric `json:"candidate"`
}

type Worst struct {
	Scenario string  `json:"scenario"`
	Language string  `json:"language"`
	Upper    float64 `json:"upper"`
}

type CoveragePoint struct {
	Families    int     `json:"families"`
	Probability float64 `json:"probability"`
	Coverage    float64 `json:"coverage"`
}

type Report struct {
	Schema   string `json:"schema"`
	Mode     string `json:"mode"`
	ReadOnly bool   `json:"read_only"`
	catalog.Scope
	At             time.Time       `json:"at"`
	KnownAt        time.Time       `json:"known_at"`
	State          string          `json:"state"`
	Reasons        []string        `json:"reasons"`
	Summary        Summary         `json:"summary"`
	Baseline       Profile         `json:"baseline"`
	Candidate      Profile         `json:"candidate"`
	Pairs          []Pair          `json:"pairs"`
	Strata         []Stratum       `json:"strata"`
	Calibration    []CoveragePoint `json:"calibration"`
	WorstBaseline  *Worst          `json:"worst_baseline"`
	WorstCandidate *Worst          `json:"worst_candidate"`
}
