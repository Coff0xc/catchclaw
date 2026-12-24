// Package catalog evaluates an offline, scoped registry of AI assets. A
// connector's local labels never establish identity or authority on their own.
package catalog

import (
	_ "embed"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const (
	InputSchema  = "catchclaw.asset-catalog-input/v1"
	ReportSchema = "catchclaw.asset-catalog/v1"
)

//go:embed sample.json
var sample string

// Sample returns an independent copy of the offline exercise.
func Sample() []byte { return []byte(sample) }

type Scope struct {
	TenantID    string `json:"tenant_id"`
	Region      string `json:"region"`
	Environment string `json:"environment"`
}

type Text struct {
	EN string `json:"en"`
	ZH string `json:"zh"`
}

type Kind struct {
	ID    string `json:"id"`
	Title Text   `json:"title"`
}

// Registration describes a stable asset. Neither names nor connector handles
// are identity keys. A new incarnation gets a new registration ID.
type Registration struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Owner string `json:"owner,omitempty"`
}

// Window is half open. A late revocation takes effect at RevokedAt on
// projections with enough knowledge to see that revocation.
type Window struct {
	ValidFrom         time.Time `json:"valid_from"`
	ValidUntil        time.Time `json:"valid_until"`
	KnownAt           time.Time `json:"known_at"`
	RevokedAt         time.Time `json:"revoked_at,omitzero"`
	RevocationKnownAt time.Time `json:"revocation_known_at,omitzero"`
}

func (w Window) Covers(at, knownAt time.Time) bool {
	return !at.Before(w.ValidFrom) && at.Before(w.ValidUntil) && !knownAt.Before(at) && !knownAt.Before(w.KnownAt) &&
		(w.RevokedAt.IsZero() || knownAt.Before(w.RevocationKnownAt) || at.Before(w.RevokedAt))
}

type Source struct {
	ID        string `json:"id"`
	Connector string `json:"connector"`
	Authority string `json:"authority"`
	Role      string `json:"role"`
	Window
	MaxAgeSeconds int `json:"max_age_seconds"`
}

// Endpoint is only meaningful within this input scope. Reuse of a name or
// rotation of its binding does not automatically map it to the previous asset.
type Endpoint struct {
	SourceID    string `json:"source_id"`
	ExternalRef string `json:"external_ref"`
	BindingID   string `json:"binding_id"`
}

type Binding struct {
	Endpoint
	Window
	AssetID  string `json:"asset_id"`
	Evidence string `json:"evidence"`
	// Optional exact references to the separate ingress and supplier cases.
	RouteRef     string                  `json:"route_ref,omitempty"`
	DependencyID string                  `json:"dependency_id,omitempty"`
	AdvisoryID   string                  `json:"advisory_id,omitempty"`
	Component    *ingest.SupplyComponent `json:"component,omitempty"`
}

type Fact struct {
	ExternalRef string            `json:"external_ref"`
	BindingID   string            `json:"binding_id"`
	Attributes  map[string]string `json:"attributes"`
	Evidence    string            `json:"evidence"`
}

// Link is an assertion from a single registered source. The registration
// fixes the evidence level. An outcome must cite an independently seen call.
type Link struct {
	From         Endpoint  `json:"from"`
	To           Endpoint  `json:"to"`
	Kind         string    `json:"kind"`
	At           time.Time `json:"at"`
	Evidence     string    `json:"evidence"`
	OperationRef string    `json:"operation_ref,omitempty"`
	CallRef      string    `json:"call_ref,omitempty"`
	ResultRef    string    `json:"result_ref,omitempty"`
}

// A batch replaces the previous snapshot in its source. Subjects names the
// actors for which the source explicitly asserts complete link coverage.
type Batch struct {
	Scope
	ID        string     `json:"id"`
	SourceID  string     `json:"source_id"`
	DataClass string     `json:"data_class"`
	At        time.Time  `json:"at"`
	KnownAt   time.Time  `json:"known_at"`
	Complete  bool       `json:"complete"`
	Facts     []Fact     `json:"facts,omitempty"`
	Subjects  []Endpoint `json:"subjects,omitempty"`
	Links     []Link     `json:"links,omitempty"`
}

// Rule is data, never program text. Field selects a source-local attribute
// or a named relation, depending on Operator.
type Rule struct {
	ID       string   `json:"id"`
	Revision string   `json:"revision"`
	Kinds    []string `json:"kinds"`
	Title    Text     `json:"title"`
	Severity string   `json:"severity"`
	SourceID string   `json:"source_id"`
	Field    string   `json:"field"`
	Operator string   `json:"operator"`
	Values   []string `json:"values"`
	Action   Text     `json:"action"`
}

type Input struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	Scope
	At       time.Time      `json:"at"`
	KnownAt  time.Time      `json:"known_at"`
	Kinds    []Kind         `json:"kinds"`
	Assets   []Registration `json:"assets"`
	Sources  []Source       `json:"sources"`
	Bindings []Binding      `json:"bindings"`
	Batches  []Batch        `json:"batches"`
	Rules    []Rule         `json:"rules"`
}

type Summary struct {
	Registered int `json:"registered"`
	Covered    int `json:"covered"`
	Risks      int `json:"risks"`
	Pending    int `json:"pending"`
	Unclaimed  int `json:"unclaimed"`
	Conflicts  int `json:"conflicts"`
}

type SourceStatus struct {
	ID         string    `json:"id"`
	Connector  string    `json:"connector"`
	Authority  string    `json:"authority"`
	Role       string    `json:"role"`
	State      string    `json:"state"`
	At         time.Time `json:"at,omitzero"`
	KnownAt    time.Time `json:"known_at,omitzero"`
	BatchID    string    `json:"batch_id,omitempty"`
	Registered int       `json:"registered"`
	Covered    int       `json:"covered"`
}

type Asset struct {
	Registration
	Key        string            `json:"key"`
	Decision   string            `json:"decision"`
	Connectors []string          `json:"connectors"`
	Attributes map[string]string `json:"attributes"`
	Evidence   []string          `json:"evidence"`
}

type Relation struct {
	ID           string    `json:"id"`
	From         string    `json:"from"`
	To           string    `json:"to"`
	Kind         string    `json:"kind"`
	Level        string    `json:"level"`
	At           time.Time `json:"at"`
	SourceID     string    `json:"source_id"`
	OperationRef string    `json:"operation_ref,omitempty"`
	ResultRef    string    `json:"result_ref,omitempty"`
	Evidence     []string  `json:"evidence"`
}

type Finding struct {
	ID       string   `json:"id"`
	AssetID  string   `json:"asset_id"`
	RuleID   string   `json:"rule_id"`
	Revision string   `json:"revision"`
	Title    Text     `json:"title"`
	Severity string   `json:"severity"`
	Decision string   `json:"decision"`
	Reason   string   `json:"reason"`
	Action   Text     `json:"action"`
	Observed string   `json:"observed,omitempty"`
	Evidence []string `json:"evidence"`
}

type Gap struct {
	Subject  string   `json:"subject"`
	Reason   string   `json:"reason"`
	Evidence []string `json:"evidence"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	Scope
	At        time.Time      `json:"at"`
	KnownAt   time.Time      `json:"known_at"`
	Summary   Summary        `json:"summary"`
	Kinds     []Kind         `json:"kinds"`
	Assets    []Asset        `json:"assets"`
	Sources   []SourceStatus `json:"sources"`
	Bindings  []Binding      `json:"bindings"`
	Relations []Relation     `json:"relations"`
	Rules     []Rule         `json:"rules"`
	Findings  []Finding      `json:"findings"`
	Gaps      []Gap          `json:"gaps"`
}
