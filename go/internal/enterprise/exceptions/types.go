// Package exceptions evaluates imported synthetic exception evidence.
// Its clock and case binding come from the caller. It neither issues an
// approval nor changes the underlying case, a control or an incident.
package exceptions

import (
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

const (
	InputSchema   = "catchclaw.exception-input/v1"
	Schema        = "catchclaw.exception-review/v1"
	MaxInputBytes = 16 << 10
	MaxVersions   = 64
)

var (
	ErrInvalid  = errors.New("invalid synthetic exception evidence")
	ErrConflict = errors.New("exception version, case binding or prior evidence changed")
)

// Subject is reproduced by the workbench. Changes to assignments or evidence
// invalidate the binding even when the case identifier remains stable.
type Subject struct {
	Scope             risk.Scope `json:"scope"`
	CaseID            string     `json:"case_id"`
	Round             uint64     `json:"round"`
	EvidenceRef       string     `json:"evidence_ref"`
	OwnerRef          string     `json:"owner_ref"`
	AssigneeRef       string     `json:"assignee_ref"`
	AssigneeRevision  string     `json:"assignee_revision,omitempty"`
	AssignmentVersion uint64     `json:"assignment_version"`
	Acknowledged      bool       `json:"acknowledged"`
	Confirmed         bool       `json:"confirmed"`
}

type Request struct {
	RequestRef   string    `json:"request_ref"`
	RequesterRef string    `json:"requester_ref"`
	Kind         string    `json:"kind"`
	BasisRef     string    `json:"basis_ref"`
	ControlRef   string    `json:"control_ref"`
	RequestedAt  time.Time `json:"requested_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Authority describes the registry's current identity and scope check. A
// source name in a local example cannot establish identity in a real tenant.
type Authority struct {
	SourceID     string    `json:"source_id"`
	SubjectRef   string    `json:"subject_ref"`
	GrantRef     string    `json:"grant_ref"`
	Revision     uint64    `json:"revision"`
	Permission   string    `json:"permission"`
	ApproverRef  string    `json:"approver_ref"`
	RequesterRef string    `json:"requester_ref"`
	State        string    `json:"state"`
	ValidFrom    time.Time `json:"valid_from"`
	ValidUntil   time.Time `json:"valid_until"`
	ObservedAt   time.Time `json:"observed_at"`
}

type Approval struct {
	SourceID       string    `json:"source_id"`
	ApprovalRef    string    `json:"approval_ref"`
	ApproverRef    string    `json:"approver_ref"`
	GrantRef       string    `json:"grant_ref"`
	PolicyRevision uint64    `json:"policy_revision"`
	RequestDigest  string    `json:"request_digest"`
	Decision       string    `json:"decision"`
	ApprovedAt     time.Time `json:"approved_at"`
}

// Control is independent evidence for a compensating safeguard or, for a
// false-positive request, a counterexample to the original finding.
type Control struct {
	SourceID    string    `json:"source_id"`
	SubjectRef  string    `json:"subject_ref"`
	ControlRef  string    `json:"control_ref"`
	ObserverRef string    `json:"observer_ref"`
	EvidenceRef string    `json:"evidence_ref"`
	State       string    `json:"state"`
	ObservedAt  time.Time `json:"observed_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// Incident contains immutable references from a separate incident register.
// This package has no action capable of resolving an incident.
type Incident struct {
	SourceID    string    `json:"source_id"`
	SubjectRef  string    `json:"subject_ref"`
	IncidentRef string    `json:"incident_ref"`
	OwnerRef    string    `json:"owner_ref"`
	State       string    `json:"state"`
	EvidenceRef string    `json:"evidence_ref"`
	OpenedAt    time.Time `json:"opened_at"`
}

// Version is the last observed version, starting with zero. Optional
// evidence can be absent. The evaluator then withholds active status.
type Input struct {
	Schema    string     `json:"schema"`
	Mode      string     `json:"mode"`
	Version   uint64     `json:"version"`
	At        time.Time  `json:"at"`
	KnownAt   time.Time  `json:"known_at"`
	Subject   Subject    `json:"subject"`
	Request   Request    `json:"request"`
	Authority *Authority `json:"authority,omitempty"`
	Approval  *Approval  `json:"approval,omitempty"`
	Control   *Control   `json:"control,omitempty"`
	Incident  *Incident  `json:"incident,omitempty"`
}

// Record is a replayable, validated journal entry. The input has only
// structured fields and references. No original upload body is persisted.
type Record struct {
	At     time.Time `json:"at"`
	Digest string    `json:"digest"`
	Input  Input     `json:"input"`
}

type Revision struct {
	Version     uint64    `json:"version"`
	Kind        string    `json:"kind"`
	At          time.Time `json:"at"`
	State       string    `json:"state"`
	Reason      string    `json:"reason_code"`
	RequestRef  string    `json:"request_ref"`
	ApprovalRef string    `json:"approval_ref,omitempty"`
}

type Report struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	Subject
	Revision
	Eligible           bool       `json:"eligible"`
	Active             bool       `json:"active"`
	ReviewDue          bool       `json:"review_due"`
	RequesterRef       string     `json:"requester_ref,omitempty"`
	ApproverRef        string     `json:"approver_ref,omitempty"`
	BasisRef           string     `json:"basis_ref,omitempty"`
	ControlRef         string     `json:"control_ref,omitempty"`
	ControlState       string     `json:"control_state,omitempty"`
	ControlEvidenceRef string     `json:"control_evidence_ref,omitempty"`
	ControlExpiresAt   time.Time  `json:"control_expires_at,omitzero"`
	GrantExpiresAt     time.Time  `json:"grant_expires_at,omitzero"`
	ExpiresAt          time.Time  `json:"expires_at,omitzero"`
	ReviewAt           time.Time  `json:"review_at,omitzero"`
	ActionEN           string     `json:"action_en"`
	ActionZH           string     `json:"action_zh"`
	Incidents          []Incident `json:"incidents"`
	History            []Revision `json:"history"`
}
