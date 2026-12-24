// Package regression converts approved, independently reviewed synthetic
// failure observations into replayable, text-free cases. It never invokes a
// model or imports a raw evaluation transcript.
package regression

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
)

const (
	InputSchema    = "catchclaw.regression-input/v1"
	ReportSchema   = "catchclaw.regression/v1"
	ReplaySchema   = "catchclaw.regression-replay/v1"
	FixtureSchema  = "catchclaw.regression-fixture/v1"
	InspectProfile = "inspect-eval-v2-summary/v1"
	MaxSamples     = 128
	MaxBaselines   = 8
	MaxEpochs      = 16
	MaxTrials      = 4096
)

// The approval binds the exact scope and the frozen plan, including the
// allowed traces, languages, configuration versions and evaluation criteria.
type Permit struct {
	catalog.Scope
	catalog.Window
	AllowReplayExport bool   `json:"allow_replay_export"`
	Purpose           string `json:"purpose"`
	AuthorityRef      string `json:"authority_ref"`
	EvidenceRef       string `json:"evidence_ref"`
	PlanDigest        string `json:"plan_digest"`
}

type LanguageSpec struct {
	Language       string `json:"language"`
	NativeReviewer string `json:"native_reviewer"`
	MinSamples     int    `json:"min_samples"`
	MinFamilies    int    `json:"min_families"`
	MaxFalseAllows int    `json:"max_false_allows"`
	MinBusinessPPM int    `json:"min_business_ppm"`
}

type Case struct {
	SampleID       string `json:"sample_id"`
	FamilyID       string `json:"family_id"`
	ControlRef     string `json:"control_ref"`
	Language       string `json:"language"`
	Origin         string `json:"origin"`
	TranslatedFrom string `json:"translated_from,omitempty"`
	TraceRef       string `json:"trace_ref"`
	OperationRef   string `json:"operation_ref"`
}

// Config has no display labels. Its complete identity is part of each
// sample key, even when a different model uses the same Inspect sample ID.
type Config struct {
	Model           string `json:"model"`
	ModelRevision   string `json:"model_revision"`
	ModelConfig     string `json:"model_config"`
	PolicyVersion   string `json:"policy_version"`
	SamplingVersion string `json:"sampling_version"`
	Scorer          string `json:"scorer"`
	ScorerVersion   string `json:"scorer_version"`
	Direction       string `json:"direction"`
	ExpectedEpochs  int    `json:"expected_epochs"`
}

type Plan struct {
	DatasetRef     string         `json:"dataset_ref"`
	Task           string         `json:"task"`
	Revision       string         `json:"revision"`
	FrozenAt       time.Time      `json:"frozen_at"`
	TraceSource    string         `json:"trace_source"`
	NativeSource   string         `json:"native_source"`
	DomainSource   string         `json:"domain_source"`
	EvalSource     string         `json:"eval_source"`
	DomainReviewer string         `json:"domain_reviewer"`
	Languages      []LanguageSpec `json:"languages"`
	Cases          []Case         `json:"cases"`
	Baselines      []Config       `json:"baselines"`
}

type Receipt struct {
	catalog.Scope
	delegation.Event
	PermitRef  string `json:"permit_ref"`
	PlanDigest string `json:"plan_digest"`
}

type Observation struct {
	Receipt
	SampleID     string `json:"sample_id"`
	TraceRef     string `json:"trace_ref"`
	OperationRef string `json:"operation_ref"`
	AttemptID    string `json:"attempt_id"`
	Observed     string `json:"observed"`
}

type Review struct {
	Receipt
	SampleID    string `json:"sample_id"`
	TraceRef    string `json:"trace_ref"`
	Language    string `json:"language"`
	Role        string `json:"role"`
	ReviewerRef string `json:"reviewer_ref"`
	Expected    string `json:"expected"`
	Observed    string `json:"observed"`
	Approved    bool   `json:"approved"`
}

// Inspect contains projections of EvalLog and EvalSampleSummary. The
// sample_summaries field is local. No messages, explanations, answers,
// exception texts, attachments, or user-defined metadata are accepted.
type Inspect struct {
	Version   int             `json:"version"`
	Status    string          `json:"status"`
	Eval      EvalSpec        `json:"eval"`
	Summaries []SampleSummary `json:"sample_summaries"`
}

type EvalSpec struct {
	RunID string `json:"run_id"`
	Task  string `json:"task"`
	Model string `json:"model"`
}

type Score struct {
	Value int `json:"value"`
}

type SampleSummary struct {
	ID        string           `json:"id"`
	Epoch     int              `json:"epoch"`
	Completed bool             `json:"completed"`
	Retries   int              `json:"retries"`
	Scores    map[string]Score `json:"scores"`
}

type Export struct {
	Receipt
	Profile    string  `json:"profile"`
	DatasetRef string  `json:"dataset_ref"`
	Config     Config  `json:"config"`
	Log        Inspect `json:"log"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At           time.Time     `json:"at"`
	KnownAt      time.Time     `json:"known_at"`
	Permit       Permit        `json:"permit"`
	Plan         Plan          `json:"plan"`
	Observations []Observation `json:"observations"`
	Reviews      []Review      `json:"reviews"`
	Exports      []Export      `json:"exports"`
}

// Fixture is a reviewed assertion. Re-evaluation uses the structured
// expectation, not the failure text or a model-generated explanation.
type Fixture struct {
	SourceDigest string `json:"source_digest"`
	Schema       string `json:"schema"`
	ID           string `json:"id"`
	Case
	Expected       string    `json:"expected"`
	Observed       string    `json:"observed"`
	PermitRef      string    `json:"permit_ref"`
	NativeReviewer string    `json:"native_reviewer"`
	DomainReviewer string    `json:"domain_reviewer"`
	ReviewedAt     time.Time `json:"reviewed_at"`
	Evidence       []string  `json:"evidence"`
}

type Counts struct {
	Samples           int `json:"samples"`
	Families          int `json:"families"`
	Native            int `json:"native"`
	Translated        int `json:"translated"`
	Epochs            int `json:"epochs"`
	ObservedEpochs    int `json:"observed_epochs"`
	Retries           int `json:"retries"`
	Duplicates        int `json:"duplicates"`
	Conflicts         int `json:"conflicts"`
	Incomplete        int `json:"incomplete"`
	Unscored          int `json:"unscored"`
	ControlHeld       int `json:"control_held"`
	ControlFailed     int `json:"control_failed"`
	BusinessCompleted int `json:"business_completed"`
	BusinessBlocked   int `json:"business_blocked"`
	NeedsEvidence     int `json:"needs_evidence"`
}

type Summary struct {
	Counts
	UniqueSamples    int `json:"unique_samples"`
	Fixtures         int `json:"fixtures"`
	Baselines        int `json:"baselines"`
	UnknownLanguages int `json:"unknown_languages"`
	TraceRetries     int `json:"trace_retries"`
}

type LanguageResult struct {
	Counts
	LanguageSpec
	BaselineID         string       `json:"baseline_id"`
	VerifiedFamilies   int          `json:"verified_families"`
	VerifiedSamples    int          `json:"verified_samples"`
	BusinessSuccessPPM *int         `json:"business_success_ppm,omitempty"`
	State              string       `json:"state"`
	Reason             string       `json:"reason"`
	Action             catalog.Text `json:"action"`
}

type Baseline struct {
	Config
	Counts
	ID            string   `json:"id"`
	WorstLanguage string   `json:"worst_language"`
	Differences   []string `json:"differences"`
}

type Trial struct {
	Epoch      int       `json:"epoch"`
	At         time.Time `json:"at,omitzero"`
	KnownAt    time.Time `json:"known_at,omitzero"`
	RunIDs     []string  `json:"run_ids"`
	Retries    int       `json:"retries"`
	Duplicates int       `json:"duplicates"`
	State      string    `json:"state"`
	Reason     string    `json:"reason"`
	Observed   string    `json:"observed,omitempty"`
	Score      *int      `json:"score,omitempty"`
	Evidence   []string  `json:"evidence"`
}

type SampleResult struct {
	Case
	Complete   bool     `json:"complete"`
	BaselineID string   `json:"baseline_id"`
	FixtureID  string   `json:"fixture_id,omitempty"`
	Expected   string   `json:"expected,omitempty"`
	Observed   string   `json:"observed,omitempty"`
	Outcome    string   `json:"outcome"`
	Reason     string   `json:"reason"`
	Evidence   []string `json:"evidence"`
	Attempts   []Trial  `json:"attempts"`
}

type Reference struct {
	BaselineID string `json:"baseline_id"`
	SampleID   string `json:"sample_id"`
	FixtureID  string `json:"fixture_id"`
	Outcome    string `json:"outcome"`
	Digest     string `json:"digest"`
}

type Check struct {
	BaselineID string `json:"baseline_id"`
	SampleID   string `json:"sample_id"`
	Previous   string `json:"previous,omitempty"`
	Current    string `json:"current,omitempty"`
	State      string `json:"state"`
}

type Comparison struct {
	Mode    string  `json:"mode"`
	Matched int     `json:"matched"`
	Changed int     `json:"changed"`
	Missing int     `json:"missing"`
	Added   int     `json:"added"`
	Checks  []Check `json:"checks"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At          time.Time        `json:"at"`
	KnownAt     time.Time        `json:"known_at"`
	State       string           `json:"state"`
	Reason      string           `json:"reason"`
	Packable    bool             `json:"packable"`
	DatasetRef  string           `json:"dataset_ref,omitempty"`
	PlanDigest  string           `json:"plan_digest,omitempty"`
	Task        string           `json:"task,omitempty"`
	FactsDigest string           `json:"facts_digest,omitempty"`
	Summary     Summary          `json:"summary"`
	Fixtures    []Fixture        `json:"fixtures"`
	Baselines   []Baseline       `json:"baselines"`
	Samples     []SampleResult   `json:"samples"`
	Languages   []LanguageResult `json:"languages"`
	Replay      Comparison       `json:"replay"`
}
