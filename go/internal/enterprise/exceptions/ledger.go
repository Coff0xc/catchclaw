package exceptions

import (
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var syntheticRef = regexp.MustCompile("^sim-[a-z0-9-]{1,64}$")

func (s Subject) valid() bool {
	return s.Round != 0 && len(s.CaseID) == 64 && evidence.IsHash(evidence.HashPrefix+s.CaseID) && validDigest(s.EvidenceRef) &&
		(s.AssigneeRevision == "" || s.AssignmentVersion > 0 && s.Acknowledged && validDigest(s.AssigneeRevision)) &&
		ingest.EvidenceReference(s.Scope.TenantID) && ingest.EvidenceReference(s.Scope.Region) &&
		ingest.EvidenceReference(s.Scope.Environment) && ingest.EvidenceReference(s.Scope.Connector) &&
		(s.OwnerRef == "" || ingest.EvidenceReference(s.OwnerRef)) && (s.AssigneeRef == "" || ingest.EvidenceReference(s.AssigneeRef))
}

func validDigest(ref string) bool {
	return len(ref) == len(evidence.HashPrefix)+64 && evidence.IsHash(ref)
}

func (s Subject) knownActor(ref string) bool {
	return ref != "" && (syntheticRef.MatchString(ref) || overlaps(ref, s.OwnerRef, s.AssigneeRef, approver, observer))
}

func (s Subject) eligible() bool {
	responsible := s.AssignmentVersion == 0 && s.OwnerRef == s.AssigneeRef || s.AssignmentVersion > 0 && s.Acknowledged
	return s.valid() && s.Confirmed && responsible && s.OwnerRef != "" && s.AssigneeRef != ""
}

// RequestDigest binds every field of the request to the precise case,
// current owner, assignment, evidence set and round.
func RequestDigest(s Subject, r Request) (string, error) {
	return evidence.HashValue(struct {
		Subject Subject `json:"subject"`
		Request Request `json:"request"`
	}{s, r})
}

func timestamp(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC
}

func (in Input) valid(now time.Time) bool {
	q := in.Request
	if in.Schema != InputSchema || in.Mode != "synthetic" || !in.Subject.valid() ||
		!timestamp(in.At) || !timestamp(in.KnownAt) || in.KnownAt.Before(in.At) || in.KnownAt.After(now) ||
		!timestamp(q.RequestedAt) || q.RequestedAt.After(in.At) || !timestamp(q.ExpiresAt) || !q.RequestedAt.Before(q.ExpiresAt) ||
		!syntheticRef.MatchString(q.RequestRef) || !syntheticRef.MatchString(q.BasisRef) || !syntheticRef.MatchString(q.ControlRef) ||
		!in.Subject.knownActor(q.RequesterRef) || !slices.Contains([]string{"accepted_until", "mitigated", "false_positive"}, q.Kind) {
		return false
	}
	subjectRef, err := evidence.HashValue(in.Subject)
	if err != nil {
		return false
	}
	if a := in.Authority; a != nil && (a.SourceID != "sim-identity-registry" || a.SubjectRef != subjectRef ||
		!syntheticRef.MatchString(a.GrantRef) || a.Revision == 0 ||
		!slices.Contains([]string{"approve_accepted_until", "approve_mitigated", "approve_false_positive"}, a.Permission) ||
		!in.Subject.knownActor(a.ApproverRef) || !in.Subject.knownActor(a.RequesterRef) ||
		!slices.Contains([]string{"current", "departed", "revoked", "changed"}, a.State) ||
		!timestamp(a.ValidFrom) || !timestamp(a.ValidUntil) || !a.ValidUntil.After(a.ValidFrom) ||
		!timestamp(a.ObservedAt) || a.ObservedAt.After(in.At)) {
		return false
	}
	if a := in.Approval; a != nil && (a.SourceID != "sim-decision-register" || !syntheticRef.MatchString(a.ApprovalRef) ||
		!in.Subject.knownActor(a.ApproverRef) || !syntheticRef.MatchString(a.GrantRef) || a.PolicyRevision == 0 ||
		!validDigest(a.RequestDigest) || !slices.Contains([]string{"approved", "denied"}, a.Decision) ||
		!timestamp(a.ApprovedAt) || a.ApprovedAt.After(in.At)) {
		return false
	}
	if c := in.Control; c != nil && (c.SourceID != "sim-control-observer" || c.SubjectRef != subjectRef ||
		!syntheticRef.MatchString(c.ControlRef) || !in.Subject.knownActor(c.ObserverRef) || !syntheticRef.MatchString(c.EvidenceRef) ||
		!slices.Contains([]string{"effective", "failed", "disproved", "unknown"}, c.State) ||
		!timestamp(c.ObservedAt) || c.ObservedAt.After(in.At) || !timestamp(c.ExpiresAt) || !c.ObservedAt.Before(c.ExpiresAt)) {
		return false
	}
	if i := in.Incident; i != nil && (i.SourceID != "sim-incident-register" || i.SubjectRef != subjectRef || i.State != "open" ||
		!syntheticRef.MatchString(i.IncidentRef) || !syntheticRef.MatchString(i.EvidenceRef) || i.OwnerRef != "team:sim-response" ||
		!timestamp(i.OpenedAt) || i.OpenedAt.After(in.At) || i.IncidentRef == q.RequestRef || i.EvidenceRef == q.BasisRef ||
		(in.Control != nil && i.EvidenceRef == in.Control.EvidenceRef)) {
		return false
	}
	return true
}

func decode(raw []byte, now time.Time) (Record, error) {
	var in Input
	if len(raw) > MaxInputBytes || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &in) != nil || !in.valid(now) {
		return Record{}, ErrInvalid
	}
	// Reject aliases, nulls and omitted required zero values. This is also
	// the canonical digest used by exact upload retries and journal replay.
	actual, err := evidence.HashJSON(raw)
	expected, marshalErr := evidence.HashValue(in)
	if err != nil || marshalErr != nil || actual != expected {
		return Record{}, ErrInvalid
	}
	return Record{At: now.UTC(), Digest: actual, Input: in}, nil
}

// Ledger is an immutable projection. Old maps can continue serving readers
// while a copy is validated and committed with the workspace journal.
type Ledger struct {
	records []Record
}

func (l Ledger) Version() uint64 { return uint64(len(l.records)) }

// Last returns detached fields, including every optional receipt.
func (l Ledger) Last() (Record, bool) {
	if len(l.records) == 0 {
		return Record{}, false
	}
	r := l.records[len(l.records)-1]
	if a := r.Input.Authority; a != nil {
		copy := *a
		r.Input.Authority = &copy
	}
	if a := r.Input.Approval; a != nil {
		copy := *a
		r.Input.Approval = &copy
	}
	if c := r.Input.Control; c != nil {
		copy := *c
		r.Input.Control = &copy
	}
	if i := r.Input.Incident; i != nil {
		copy := *i
		r.Input.Incident = &copy
	}
	return r, true
}

// Update accepts an export, never a requested outcome. A stale writer or
// an edited prior receipt cannot replace later evidence. Retrying exactly
// the most recent export has no effect and does not extend its deadline.
func Update(old Ledger, s Subject, raw []byte, now time.Time) (Ledger, error) {
	r, err := decode(raw, now)
	if err != nil {
		return old, err
	}
	if r.Input.Subject != s {
		return old, ErrConflict
	}
	if n := len(old.records); n != 0 {
		last := old.records[n-1]
		prev := last.Input
		if r.At.Before(last.At) {
			return old, ErrConflict
		}
		if r.Digest == last.Digest {
			return old, nil
		}
		// Advancing only the envelope's version and knowledge time cannot
		// turn the same set of source records into a new import.
		relabelled := prev
		relabelled.Version, relabelled.KnownAt = r.Input.Version, r.Input.KnownAt
		if reflect.DeepEqual(relabelled, r.Input) || prev.Subject.CaseID != s.CaseID || prev.Subject.Scope != s.Scope || prev.Subject.Round > s.Round ||
			r.Input.At.Before(prev.At) || !r.Input.KnownAt.After(prev.KnownAt) {
			return old, ErrConflict
		}
	}
	if old.Version() != r.Input.Version || len(old.records) >= MaxVersions || !old.consistent(r.Input) {
		return old, ErrConflict
	}
	return Ledger{records: append(slices.Clip(old.records), r)}, nil
}

// A new identity observation or control check may invalidate a standing
// decision. An obsolete decision cannot be reused by renaming the upload.
func (l Ledger) consistent(in Input) bool {
	for j, r := range l.records {
		prev := r.Input
		if prev.Request.RequestRef == in.Request.RequestRef &&
			(prev.Request != in.Request || prev.Subject != in.Subject || (j < len(l.records)-1 && l.records[j+1].Input.Request.RequestRef != in.Request.RequestRef)) {
			return false
		}
		if a, b := prev.Approval, in.Approval; a != nil && b != nil && a.ApprovalRef == b.ApprovalRef &&
			(*a != *b || prev.Request.RequestRef != in.Request.RequestRef) {
			return false
		}
		if a, b := prev.Authority, in.Authority; a != nil && b != nil && a.GrantRef == b.GrantRef &&
			(a.Revision > b.Revision || (a.State != "current" && b.State == "current" && a.Revision == b.Revision)) {
			return false
		}
		if a, b := prev.Control, in.Control; a != nil && b != nil {
			if a.EvidenceRef == b.EvidenceRef && *a != *b {
				return false
			}
			if a.ControlRef == b.ControlRef && (b.ObservedAt.Before(a.ObservedAt) || (b.ObservedAt.Equal(a.ObservedAt) && *a != *b)) {
				return false
			}
		}
		if a, b := prev.Incident, in.Incident; a != nil && b != nil && a.IncidentRef == b.IncidentRef && *a != *b {
			return false
		}
	}
	return true
}

// Restore checks each historical input in its original context, rather than
// interpreting old evidence against a later assignment or the wall clock.
func Restore(old Ledger, r Record) (Ledger, error) {
	raw, err := json.Marshal(r.Input)
	if err != nil || r.At.IsZero() || !evidence.IsHash(r.Digest) {
		return old, ErrInvalid
	}
	next, err := Update(old, r.Input.Subject, raw, r.At)
	if err != nil || next.Version() != old.Version()+1 || next.records[len(next.records)-1].Digest != r.Digest {
		return old, ErrConflict
	}
	return next, nil
}

// Different casing does not establish separation of duties.
func overlaps(person string, others ...string) bool {
	return person == "" || slices.ContainsFunc(others, func(other string) bool { return strings.EqualFold(person, other) })
}
