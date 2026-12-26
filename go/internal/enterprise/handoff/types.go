// Package handoff compares two bounded, synthetic handoff exercises with
// independent frozen labels. It neither authorizes a pilot nor sends work.
package handoff

import (
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

const (
	InputSchema  = "catchclaw.handoff-input/v1"
	ReportSchema = "catchclaw.handoff/v1"
	MaxInput     = 1 << 20
	Existing     = "existing"
	Product      = "catchclaw"
)

var ErrInput = errors.New("expected a bounded synthetic handoff exercise with its independently frozen comparison set")

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At                   time.Time     `json:"at"`
	KnownAt              time.Time     `json:"known_at"`
	FrozenDigest         string        `json:"frozen_digest"`
	ServiceRef           string        `json:"service_ref"`
	LabelRef             string        `json:"label_ref"`
	ReviewerRef          string        `json:"reviewer_ref"`
	VerifierRef          string        `json:"verifier_ref"`
	State                string        `json:"state"`
	Reason               string        `json:"reason"`
	Reasons              []string      `json:"reasons"`
	Action               catalog.Text  `json:"action"`
	ReadOnly             bool          `json:"read_only"`
	ExpansionRecommended bool          `json:"expansion_recommended"`
	Summary              Summary       `json:"summary"`
	Timing               []Metric      `json:"timing"`
	Rounds               []RoundResult `json:"rounds"`
	Pairs                []PairResult  `json:"pairs"`
	Rows                 []RowResult   `json:"rows"`
}

type Summary struct {
	Teams             int      `json:"teams"`
	Deployments       int      `json:"deployments"`
	Pairs             int      `json:"pairs"`
	CompletePairs     int      `json:"complete_pairs"`
	Rows              int      `json:"rows"`
	CompleteRows      int      `json:"complete_rows"`
	Critical          int      `json:"critical"`
	Waiting           int      `json:"waiting"`
	Unknown           int      `json:"unknown"`
	Duplicates        int      `json:"duplicates"`
	Existing          Effort   `json:"existing"`
	CatchClaw         Effort   `json:"catchclaw"`
	NetMinutes        *int     `json:"net_minutes,omitempty"`
	NetIncludingSetup *int     `json:"net_including_setup,omitempty"`
	PaybackRounds     *float64 `json:"payback_rounds,omitempty"`
}

// Minutes excludes one-time onboarding. A missing record prevents a net claim.
type Effort struct {
	Work
	OnboardingRecorded bool `json:"onboarding_recorded"`
	Onboarding         int  `json:"onboarding"`
	Minutes            int  `json:"minutes"`
	Missing            int  `json:"missing"`
}

type Work struct {
	Investigation int `json:"investigation"`
	Review        int `json:"review"`
	Supplement    int `json:"supplement"`
	FalsePositive int `json:"false_positive"`
	Maintenance   int `json:"maintenance"`
}

type Metric struct {
	Name      string       `json:"name"`
	Existing  Distribution `json:"existing"`
	CatchClaw Distribution `json:"catchclaw"`
}

type Distribution struct {
	Total          int      `json:"total"`
	Completed      int      `json:"completed"`
	Unknown        int      `json:"unknown"`
	Waiting        int      `json:"waiting"`
	WaitingSeconds int64    `json:"waiting_seconds"`
	MedianSeconds  *float64 `json:"median_seconds,omitempty"`
	P90Seconds     *int64   `json:"p90_seconds,omitempty"`
}

type RoundResult struct {
	RoundID          string `json:"round_id"`
	First            string `json:"first"`
	MappingRef       string `json:"mapping_ref"`
	Reused           bool   `json:"reused"`
	Faster           bool   `json:"faster"`
	Pairs            int    `json:"pairs"`
	CompletePairs    int    `json:"complete_pairs"`
	ExistingMinutes  int    `json:"existing_minutes"`
	CatchClawMinutes int    `json:"catchclaw_minutes"`
	NetMinutes       *int   `json:"net_minutes,omitempty"`
}

type PairResult struct {
	PairID     string    `json:"pair_id"`
	RoundID    string    `json:"round_id"`
	Kind       string    `json:"kind"`
	ObservedAt time.Time `json:"observed_at"`
	OccurredAt time.Time `json:"occurred_at,omitzero"`
	DueSeconds int64     `json:"due_seconds"`
	Origin     string    `json:"origin"`
	SourceRef  string    `json:"source_ref"`
	Existing   RunResult `json:"existing"`
	CatchClaw  RunResult `json:"catchclaw"`
}

type RunResult struct {
	MappingRef      string    `json:"mapping_ref,omitempty"`
	StartedAt       time.Time `json:"started_at"`
	ObservedThrough time.Time `json:"observed_through"`
	OnTime          int       `json:"on_time"`
	Overdue         int       `json:"overdue"`
	Cancelled       int       `json:"cancelled"`
	Unclaimed       int       `json:"unclaimed"`
	FalsePositive   int       `json:"false_positive"`
	Missed          int       `json:"missed"`
	Misassigned     int       `json:"misassigned"`
	Total           int       `json:"total"`
	Completed       int       `json:"completed"`
	Critical        int       `json:"critical"`
	Waiting         int       `json:"waiting"`
	Unknown         int       `json:"unknown"`
	Duplicates      int       `json:"duplicates"`
	Rework          int       `json:"rework"`
	Minutes         *int      `json:"minutes,omitempty"`
	Seconds         *int64    `json:"seconds,omitempty"`
	WaitingSeconds  int64     `json:"waiting_seconds"`
}

type RowResult struct {
	PairID       string  `json:"pair_id"`
	DeploymentID string  `json:"deployment_id"`
	BindingID    string  `json:"binding_id"`
	Revision     string  `json:"revision"`
	Expected     Outcome `json:"expected"`
	Existing     Finding `json:"existing"`
	CatchClaw    Finding `json:"catchclaw"`
}

type Outcome struct {
	OwnerRef    string `json:"owner_ref"`
	Decision    string `json:"decision"`
	Action      string `json:"action"`
	Gap         string `json:"gap"`
	EvidenceRef string `json:"evidence_ref"`
}

type Finding struct {
	Outcome
	State          string   `json:"state"`
	Reason         string   `json:"reason"`
	Reasons        []string `json:"reasons"`
	Rework         int      `json:"rework"`
	Seconds        *int64   `json:"seconds,omitempty"`
	WaitingSeconds int64    `json:"waiting_seconds"`
	ReceiptRef     string   `json:"receipt_ref,omitempty"`
}
