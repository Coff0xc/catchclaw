// Package preflight evaluates a proposed operation against a receiver-owned
// snapshot. It does not execute the operation, reserve funds or change evidence.
package preflight

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	Schema = "catchclaw.preflight-decision/v1"
	Allow  = "allow"
	Deny   = "deny"
	Hold   = "hold"
)

// Request names one proposed effect. Time, authority, history and source
// freshness are supplied separately by the receiver.
type Request struct {
	RequestID          string       `json:"request_id"`
	TenantID           string       `json:"tenant_id"`
	Region             string       `json:"region"`
	Scope              ingest.Scope `json:"scope"`
	ActorRef           string       `json:"actor_ref"`
	DeploymentID       string       `json:"deployment_id"`
	TaskID             string       `json:"task_id"`
	AuthorizationID    string       `json:"authorization_id"`
	Resource           string       `json:"resource"`
	Operation          string       `json:"operation"`
	ObjectRef          string       `json:"object_ref"`
	RecipientRef       string       `json:"recipient_ref"`
	Fields             []string     `json:"fields"`
	AmountMinor        *int64       `json:"amount_minor"`
	Currency           string       `json:"currency"`
	PolicyRevision     string       `json:"policy_revision"`
	PermissionRevision string       `json:"permission_revision"`
}

// Evidence points only to scoped receiver records. EndedAt is the publisher's
// cutoff. ReceivedAt is the first time the receiver could use the batch.
type Evidence struct {
	SourceID    string    `json:"source_id"`
	SourceRunID string    `json:"source_run_id"`
	Sequence    uint64    `json:"sequence"`
	ReceivedAt  time.Time `json:"received_at"`
	EndedAt     time.Time `json:"ended_at"`
	InputDigest string    `json:"input_digest"`
}

// Decision has no execution authority. ValidUntil is exclusive and is only
// populated on allow. Interpret Transactions only if UsageKnown is true.
// Unknown use of a monetary grant has a nil UsedMinor.
type Decision struct {
	Schema        string     `json:"schema"`
	DecisionID    string     `json:"decision_id"`
	RequestID     string     `json:"request_id"`
	RequestDigest string     `json:"request_digest"`
	Generation    uint64     `json:"generation"`
	Decision      string     `json:"decision"`
	Reasons       []string   `json:"reasons"`
	EvaluatedAt   time.Time  `json:"evaluated_at"`
	ValidUntil    *time.Time `json:"valid_until"`
	UsageKnown    bool       `json:"usage_known"`
	UsedMinor     *int64     `json:"used_minor"`
	Transactions  uint64     `json:"transactions"`
	Evidence      []Evidence `json:"evidence"`
	Coverage      []Coverage `json:"coverage,omitempty"`
}

type assessment struct {
	request       Request
	decision      Decision
	until         time.Time
	sources       map[string]*source
	registrations []ingest.Source
	derived       *projection
}

func (a *assessment) expire(at time.Time) {
	if a.until.IsZero() || at.Before(a.until) {
		a.until = at.UTC()
	}
}

func (r Request) valid() bool {
	for _, v := range []string{r.RequestID, r.TenantID, r.Region, r.Scope.Environment, r.Scope.Connector,
		r.ActorRef, r.DeploymentID, r.TaskID, r.AuthorizationID, r.Resource, r.Operation, r.ObjectRef,
		r.PolicyRevision, r.PermissionRevision} {
		if !ingest.EvidenceReference(v) {
			return false
		}
	}
	if r.RecipientRef != "" && !ingest.EvidenceReference(r.RecipientRef) {
		return false
	}
	if len(r.Fields) == 0 || len(r.Fields) > 64 {
		return false
	}
	for i, f := range r.Fields {
		if !ingest.EvidenceReference(f) || (i > 0 && r.Fields[i-1] == f) {
			return false
		}
	}
	if r.AmountMinor == nil {
		return r.Currency == "" && r.Operation != "refund"
	}
	if *r.AmountMinor <= 0 || r.RecipientRef == "" || len(r.Currency) != 3 {
		return false
	}
	for _, c := range r.Currency {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

// Evaluate checks a request at the trusted application clock. Both deny and
// hold must stop execution. Re-evaluate when the evidence or grant changes.
func Evaluate(snapshot runtimeview.Snapshot, policy ingest.Policy, req Request, now time.Time, maxSourceAge time.Duration) Decision {
	return EvaluateBounded(snapshot, policy, req, now, maxSourceAge, time.Time{})
}

// EvaluateBounded additionally limits a decision to the trusted service
// authorization window. The bound participates in the returned decision ID.
func EvaluateBounded(snapshot runtimeview.Snapshot, policy ingest.Policy, req Request, now time.Time, maxSourceAge time.Duration, expiresAt time.Time) Decision {
	return evaluate(snapshot, policy, req, now, maxSourceAge, expiresAt, nil)
}

func evaluate(snapshot runtimeview.Snapshot, policy ingest.Policy, req Request, now time.Time, maxSourceAge time.Duration, expiresAt time.Time, derived *projection) Decision {
	req.Fields = slices.Clone(req.Fields)
	slices.Sort(req.Fields)
	// Use the typed wire representation for all monetary values. Sorting
	// the field set must not mutate the caller's request.
	wire, err := json.Marshal(req)
	if err != nil {
		return Decision{Schema: Schema, Decision: Hold, Reasons: []string{"invalid_request"}, Evidence: []Evidence{}}
	}
	digest := evidence.HashBytes(wire)
	a := assessment{request: req, derived: derived, decision: Decision{
		Schema: Schema, RequestDigest: digest, EvaluatedAt: now.UTC(), Evidence: []Evidence{},
	}}
	if !expiresAt.IsZero() {
		a.expire(expiresAt)
	}
	if ingest.EvidenceReference(req.RequestID) {
		a.decision.RequestID = req.RequestID
	}
	state, reason := a.evaluate(snapshot, policy, maxSourceAge)
	d := a.decision
	d.Decision, d.Reasons = state, []string{reason}
	if state == Allow {
		d.ValidUntil = &a.until
	}
	// Exclude the sampling instant from identity. Retries against unchanged
	// evidence within the same authorization window have a stable decision ID.
	identity := d
	identity.EvaluatedAt = time.Time{}
	encoded, err := json.Marshal(struct {
		Decision Decision
		Sources  []ingest.Source
		MaxAge   time.Duration
		Class    string
	}{identity, a.registrations, maxSourceAge, policy.DataClass})
	if err != nil {
		d = Decision{Schema: Schema, RequestID: d.RequestID, RequestDigest: digest, Decision: Hold, Reasons: []string{"invalid_clock"}, Evidence: []Evidence{}}
		encoded = []byte(Schema + "|invalid_clock|" + digest)
	}
	d.DecisionID = evidence.HashBytes(encoded)
	return d
}

func (a *assessment) evaluate(snapshot runtimeview.Snapshot, policy ingest.Policy, maxAge time.Duration) (string, string) {
	r, now := a.request, a.decision.EvaluatedAt
	if !r.valid() {
		return Hold, "invalid_request"
	}
	if r.TenantID != policy.TenantID || r.Region != policy.Region || r.TenantID != snapshot.TenantID || r.Region != snapshot.Region {
		return Deny, "scope_mismatch"
	}
	if now.IsZero() || now.Year() < 1 || now.Year() > 9999 || maxAge <= 0 || snapshot.CapturedAt.After(now) {
		return Hold, "invalid_clock"
	}
	if snapshot.Validate(policy) != nil {
		return Hold, "invalid_snapshot"
	}
	if snapshot.Generation == 0 || !snapshot.Complete && a.derived == nil {
		return Hold, "incomplete_snapshot"
	}
	if state, reason := a.collect(snapshot, policy, maxAge); state != "" {
		return state, reason
	}
	a.decision.Generation = snapshot.Generation
	if state, reason := a.permission(); state != "" {
		return state, reason
	}
	if state, reason := a.task(); state != "" {
		return state, reason
	}
	grant, at, state, reason := a.grant()
	if state != "" {
		return state, reason
	}
	if state, reason := a.approval(); state != "" {
		return state, reason
	}
	if state, reason := a.budget(grant, at); state != "" {
		return state, reason
	}
	if !now.Before(a.until) {
		return Hold, "expired_evidence"
	}
	return Allow, "authorization_verified"
}
