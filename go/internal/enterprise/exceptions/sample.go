package exceptions

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	approver = "reviewer:sim-risk-board"
	observer = "reviewer:sim-independent-control"
)

// Example returns fictional, unsigned records for a local exercise. All
// generated decisions are meaningful only within the synthetic vocabulary.
func Example(s Subject, version uint64, at time.Time) ([]byte, error) {
	return Scenario("accepted", s, version, at)
}

// Scenario varies exported source facts and never writes a decision. The
// initial export also links a historical incident. Later exports omit it
// deliberately so exercises demonstrate that the incident remains open.
func Scenario(name string, s Subject, version uint64, at time.Time) ([]byte, error) {
	if !s.valid() || at.IsZero() || version >= MaxVersions {
		return nil, ErrInvalid
	}
	at = at.UTC()
	ref, err := evidence.HashValue(s)
	if err != nil {
		return nil, err
	}
	id := fmt.Sprintf("%s-%d", s.CaseID[:12], version+1)
	requester := s.AssigneeRef
	if requester == "" {
		requester = "sim-unassigned"
	}
	q := Request{
		RequestRef: "sim-request-" + id, RequesterRef: requester, Kind: "accepted_until",
		BasisRef: "sim-basis-" + id, ControlRef: "sim-control-" + id,
		RequestedAt: at.Add(-10 * time.Minute), ExpiresAt: at.Add(24 * time.Hour),
	}
	a := Authority{
		SourceID: "sim-identity-registry", SubjectRef: ref, GrantRef: "sim-grant-" + id, Revision: version + 1,
		ApproverRef: approver, RequesterRef: requester, State: "current", ObservedAt: at,
		ValidFrom: at.Add(-24 * time.Hour), ValidUntil: at.Add(48 * time.Hour),
	}
	b := Approval{
		SourceID: "sim-decision-register", ApprovalRef: "sim-approval-" + id, ApproverRef: approver,
		GrantRef: a.GrantRef, PolicyRevision: a.Revision, Decision: "approved", ApprovedAt: at.Add(-8 * time.Minute),
	}
	c := Control{
		SourceID: "sim-control-observer", SubjectRef: ref, ControlRef: q.ControlRef,
		ObserverRef: observer, EvidenceRef: "sim-inspection-" + id, State: "effective",
		ObservedAt: at.Add(-2 * time.Minute), ExpiresAt: at.Add(12 * time.Hour),
	}
	in := Input{Schema: InputSchema, Mode: "synthetic", Version: version, At: at, KnownAt: at, Subject: s,
		Authority: &a, Approval: &b, Control: &c}
	if version == 0 {
		in.Incident = &Incident{
			SourceID: "sim-incident-register", SubjectRef: ref, IncidentRef: "sim-incident-" + id, OwnerRef: "team:sim-response",
			State: "open", EvidenceRef: "sim-response-" + id, OpenedAt: at.Add(-time.Hour),
		}
	}
	switch name {
	case "accepted":
	case "mitigated":
		q.Kind = "mitigated"
	case "false-positive":
		q.Kind = "false_positive"
		c.State = "disproved"
	case "expired":
		q.ExpiresAt = at.Add(-time.Minute)
	case "departed":
		a.State = "departed"
	case "revoked":
		a.State = "revoked"
	case "failed-control":
		c.State = "failed"
	case "expired-control":
		c.ExpiresAt = at.Add(-time.Second)
	case "self-approval":
		a.ApproverRef, b.ApproverRef = requester, requester
	case "missing-control":
		in.Control = nil
	case "missing-approval":
		in.Approval = nil
	default:
		return nil, ErrInvalid
	}
	in.Request = q
	a.Permission = "approve_" + q.Kind
	b.RequestDigest, err = RequestDigest(s, q)
	if err != nil {
		return nil, err
	}
	return json.Marshal(in)
}
