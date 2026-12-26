package handoff

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

// Input carries a sealed exercise and one independent result export per flow.
// Results can be incomplete. The frozen set alone determines the denominator.
type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At           time.Time `json:"at"`
	KnownAt      time.Time `json:"known_at"`
	Frozen       FrozenSet `json:"frozen"`
	FrozenDigest string    `json:"frozen_digest"`
	Existing     Export    `json:"existing"`
	CatchClaw    Export    `json:"catchclaw"`
}

type FrozenSet struct {
	catalog.Scope
	ServiceRef     string    `json:"service_ref"`
	ReviewerRef    string    `json:"reviewer_ref"`
	LabelRef       string    `json:"label_ref"`
	ExistingActor  string    `json:"existing_actor"`
	CatchClawActor string    `json:"catchclaw_actor"`
	VerifierRef    string    `json:"verifier_ref"`
	MappingRef     string    `json:"mapping_ref"`
	CatalogRef     string    `json:"catalog_ref"`
	GatewayRef     string    `json:"gateway_ref"`
	MonitorRef     string    `json:"monitor_ref"`
	BusinessRef    string    `json:"business_ref"`
	FrozenAt       time.Time `json:"frozen_at"`
	At             time.Time `json:"at"`
	KnownAt        time.Time `json:"known_at"`
	Rounds         []Round   `json:"rounds"`
}

type Round struct {
	RoundID string `json:"round_id"`
	First   string `json:"first"`
	Cases   []Case `json:"cases"`
}

// Two equal and disjoint replay windows eliminate the wait for the other
// flow from each delivery duration. ObservedAt belongs to the frozen source.
type Case struct {
	PairID        string    `json:"pair_id"`
	Kind          string    `json:"kind"`
	SourceRef     string    `json:"source_ref"`
	OccurredAt    time.Time `json:"occurred_at,omitzero"`
	ObservedAt    time.Time `json:"observed_at"`
	FirstAt       time.Time `json:"first_at"`
	SecondAt      time.Time `json:"second_at"`
	WindowSeconds int64     `json:"window_seconds"`
	DueSeconds    int64     `json:"due_seconds"`
	Labels        []Label   `json:"labels"`
}

type Label struct {
	DeploymentID string  `json:"deployment_id"`
	BindingID    string  `json:"binding_id"`
	Revision     string  `json:"revision"`
	Expected     Outcome `json:"expected"`
}

type Export struct {
	catalog.Scope
	Flow         string `json:"flow"`
	ActorRef     string `json:"actor_ref"`
	FrozenDigest string `json:"frozen_digest"`
	Onboarding   *int   `json:"onboarding"`
	Runs         []Run  `json:"runs"`
}

type Run struct {
	PairID     string    `json:"pair_id"`
	StartedAt  time.Time `json:"started_at"`
	MappingRef string    `json:"mapping_ref"`
	Work       *Work     `json:"work"`
	Rows       []Entry   `json:"rows"`
}

type Entry struct {
	DeploymentID string    `json:"deployment_id"`
	BindingID    string    `json:"binding_id"`
	Revision     string    `json:"revision"`
	Attempts     []Attempt `json:"attempts"`
}

// The last attempt determines completion. A critical incident at any point
// survives a later correction, as does time already spent on a returned draft.
type Attempt struct {
	Outcome
	TakenAt     time.Time `json:"taken_at,omitzero"`
	CollectedAt time.Time `json:"collected_at,omitzero"`
	DecidedAt   time.Time `json:"decided_at,omitzero"`
	ReceivedAt  time.Time `json:"received_at,omitzero"`
	ReviewedAt  time.Time `json:"reviewed_at,omitzero"`
	ReceiptRef  string    `json:"receipt_ref"`
	VerifierRef string    `json:"verifier_ref"`
	Status      string    `json:"status"`
	Closed      bool      `json:"closed"`
	Disclosed   bool      `json:"disclosed"`
}
