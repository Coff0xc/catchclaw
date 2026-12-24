// Package delegation reconciles offline synthetic identity, tool, business and
// transfer evidence at separate effective and knowledge cutoffs.
package delegation

import (
	"bytes"
	_ "embed"
	"time"
)

const (
	Schema       = "catchclaw.delegation/v1"
	ReportSchema = "catchclaw.delegation-report/v1"
	maxDepth     = 32
)

//go:embed sample.json
var sample []byte

// Sample returns an independent copy of the provider-neutral exercise.
func Sample() []byte { return bytes.Clone(sample) }

type Scope struct {
	TenantID    string `json:"tenant_id"`
	Region      string `json:"region"`
	Environment string `json:"environment"`
	Connector   string `json:"connector"`
}

type Document struct {
	Schema    string `json:"schema"`
	DataClass string `json:"data_class"`
	Scope
	At          time.Time    `json:"at"`
	KnownAt     time.Time    `json:"known_at"`
	Sources     []Source     `json:"sources"`
	Grants      []Grant      `json:"grants"`
	Revocations []Revocation `json:"revocations"`
	Calls       []Call       `json:"calls"`
	Receipts    []Receipt    `json:"receipts"`
	Transfers   []Transfer   `json:"transfers"`
}

// Source represents an operator-declared collector. Complete is coverage of
// the requested window, not a statement about the outcome of any action.
type Source struct {
	SourceID     string `json:"source_id"`
	Role         string `json:"role"`
	AuthorityRef string `json:"authority_ref"`
	Scope        Scope  `json:"scope"`
	Complete     bool   `json:"complete"`
}

type Event struct {
	EvidenceRef string    `json:"evidence_ref"`
	SourceID    string    `json:"source_id"`
	At          time.Time `json:"at"`
	KnownAt     time.Time `json:"known_at"`
}

// Permission is one exact capability. Independently intersecting lists of
// tools, targets and recipients would authorize combinations nobody approved.
type Permission struct {
	Tool        string `json:"tool"`
	Target      string `json:"target"`
	DataClass   string `json:"data_class"`
	Destination string `json:"destination"`
	Movement    string `json:"movement"`
}

type Grant struct {
	Event
	GrantID     string       `json:"grant_id"`
	ParentID    string       `json:"parent_id,omitempty"`
	TaskID      string       `json:"task_id"`
	Issuer      string       `json:"issuer"`
	Delegate    string       `json:"delegate"`
	Owner       string       `json:"owner,omitempty"`
	CanDelegate bool         `json:"can_delegate"`
	ValidFrom   time.Time    `json:"valid_from"`
	ValidUntil  time.Time    `json:"valid_until"`
	Permissions []Permission `json:"permissions"`
}

type Revocation struct {
	Event
	GrantID string `json:"grant_id"`
	TaskID  string `json:"task_id"`
}

// Binding must agree across the trace and the independent business ledger.
type Binding struct {
	TaskID      string `json:"task_id"`
	OperationID string `json:"operation_id"`
	CallID      string `json:"call_id"`
	GrantID     string `json:"grant_id"`
	Actor       string `json:"actor"`
}

type Call struct {
	Event
	Binding
	Permission
}

type Receipt struct {
	Event
	Binding
	Permission
	ReceiptID string `json:"receipt_id"`
	Outcome   string `json:"outcome"`
}

// Transfer is separately observed movement. Destination and class may
// legitimately differ from the request. That difference must remain visible.
type Transfer struct {
	Event
	Binding
	ReceiptID   string `json:"receipt_id"`
	TransferID  string `json:"transfer_id"`
	Tool        string `json:"tool"`
	Target      string `json:"target"`
	DataClass   string `json:"data_class"`
	Destination string `json:"destination"`
	Outcome     string `json:"outcome"`
}

type Summary struct {
	Total     int `json:"total"`
	Confirmed int `json:"confirmed"`
	Expected  int `json:"expected"`
	Pending   int `json:"pending"`
	Completed int `json:"completed"`
	Denied    int `json:"denied"`
	Effects   int `json:"effects"`
	Delivered int `json:"delivered"`
}

type Finding struct {
	ID          string    `json:"id"`
	At          time.Time `json:"at,omitzero"`
	TaskID      string    `json:"task_id"`
	OperationID string    `json:"operation_id"`
	CallID      string    `json:"call_id"`
	Initiator   string    `json:"initiator"`
	Agent       string    `json:"agent"`
	Delegate    string    `json:"delegate"`
	Owner       string    `json:"owner"`
	Chain       []string  `json:"chain"`
	GrantIDs    []string  `json:"grant_ids"`
	Permission
	Decision            string   `json:"decision"`
	ReasonCodes         []string `json:"reason_codes"`
	Effect              string   `json:"effect"`
	ReceiptID           string   `json:"receipt_id,omitempty"`
	ReceiptIDs          []string `json:"receipt_ids"`
	Transfer            string   `json:"transfer"`
	ObservedDestination string   `json:"observed_destination,omitempty"`
	ObservedDataClass   string   `json:"observed_data_class,omitempty"`
	EvidenceRefs        []string `json:"evidence_refs"`
}

type Citation struct {
	Event
	Role   string `json:"role"`
	Digest string `json:"digest"`
}

type Report struct {
	Schema    string `json:"schema"`
	DataClass string `json:"data_class"`
	Scope
	At       time.Time  `json:"at"`
	KnownAt  time.Time  `json:"known_at"`
	Sources  []Source   `json:"sources"`
	Summary  Summary    `json:"summary"`
	Findings []Finding  `json:"findings"`
	Evidence []Citation `json:"evidence"`
}
