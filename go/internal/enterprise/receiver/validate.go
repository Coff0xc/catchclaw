package receiver

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const maximumMinor = 1_000_000_000_000

func (a Amount) MarshalJSON() ([]byte, error) {
	digits := strconv.FormatInt(a.Value, 10)
	if a.Quoted {
		digits = strconv.Quote(digits)
	}
	return []byte(digits), nil
}

func (a *Amount) UnmarshalJSON(raw []byte) error {
	quoted := len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"'
	if quoted {
		raw = raw[1 : len(raw)-1]
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || n < -maximumMinor || n > maximumMinor || strconv.FormatInt(n, 10) != string(raw) {
		return errors.New("expected a bounded integer or its exact quoted decimal representation")
	}
	*a = Amount{Value: n, Quoted: quoted}
	return nil
}

func validRefs(refs ...string) bool {
	for _, ref := range refs {
		if !ingest.EvidenceReference(ref) {
			return false
		}
	}
	return true
}

func stamps(times ...time.Time) bool {
	for _, t := range times {
		if t.IsZero() || t.Location() != time.UTC || t.Nanosecond()%int(time.Millisecond) != 0 {
			return false
		}
	}
	return true
}

func currency(s string) bool {
	return s == "USD" || s == "EUR" || s == "CNY" || s == "JPY"
}

func (d Definition) valid() bool {
	return validRefs(d.Tool, d.Version, d.DefinitionRef, d.Receiver, d.Action) &&
		(d.AmountType == "integer" || d.AmountType == "string") && currency(d.Currency) && d.LimitMinor > 0 && d.LimitMinor <= maximumMinor
}

func (r Request) valid() bool { return validRefs(r.TargetRef) && currency(r.Currency) }

func decode(raw []byte) (Input, error) {
	var in Input
	// Bound allocations before expanding rows. The schema has no free
	// strings, embedded documents or arbitrary arrays.
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) ||
		bytes.Count(raw, []byte("{")) > 3*MaxRecords+2*MaxTasks+32 ||
		bytes.Count(raw, []byte("[")) > MaxTasks+4 || bytes.Count(raw, []byte(",")) > 32*MaxRecords+16*MaxTasks+256 {
		return Input{}, errors.New("receiver input exceeds wire limits")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || !json.Valid(raw) ||
		in.Sources == nil || len(in.Sources) > 6 || in.Records == nil || len(in.Records) > MaxRecords ||
		len(in.Tasks) == 0 || len(in.Tasks) > MaxTasks {
		return Input{}, errors.New("expected a single bounded receiver document with explicit arrays")
	}
	// Reject case-folded keys, duplicate members, null substitutions and
	// omitted zero values before a typed projection can normalize them.
	wire, e1 := evidence.HashJSON(raw)
	typed, e2 := evidence.HashValue(in)
	if e1 != nil || e2 != nil || wire != typed {
		return Input{}, errors.New("expected exact receiver fields and unambiguous JSON values")
	}
	if err := in.authorized(); err != nil {
		return Input{}, err
	}
	return in, nil
}

func (in *Input) authorized() error {
	p, c := in.Permit, in.Contract
	if in.Schema != InputSchema || in.Mode != "synthetic" ||
		!validRefs(in.TenantID, in.Region, in.Environment, in.DeploymentID, in.Revision, in.BindingID) ||
		!stamps(in.At, in.KnownAt, in.WindowStart) || !in.WindowStart.Before(in.At) || in.KnownAt.Before(in.At) ||
		in.At.Sub(in.WindowStart) > 31*24*time.Hour {
		return errors.New("expected a synthetic deployment and ordered UTC millisecond cutoffs")
	}
	if p.Deployment != in.Deployment || p.ContractRef != c.EvidenceRef ||
		!validRefs(p.AuthorityRef, p.EvidenceRef) || !stamps(p.ValidFrom, p.ValidUntil, p.KnownAt) ||
		p.KnownAt.After(in.WindowStart) || !p.Covers(in.WindowStart, in.KnownAt) || !p.Covers(in.KnownAt, in.KnownAt) ||
		(p.RevokedAt.IsZero() && !p.RevocationKnownAt.IsZero()) ||
		(!p.RevokedAt.IsZero() && (!stamps(p.RevokedAt, p.RevocationKnownAt) || p.RevokedAt.Before(p.ValidFrom) ||
			p.RevokedAt.After(p.ValidUntil) || p.RevocationKnownAt.Before(p.RevokedAt))) {
		return errors.New("observation authority does not cover this deployment, contract or review time")
	}
	if c.Deployment != in.Deployment || !c.valid() || c.AmountType != "integer" ||
		!validRefs(c.AuthorityRef, c.EvidenceRef, c.OwnerRef) || !stamps(c.ApprovedAt, c.KnownAt) ||
		c.ApprovedAt.After(in.WindowStart) || c.KnownAt.Before(c.ApprovedAt) || c.KnownAt.After(in.KnownAt) ||
		strings.EqualFold(c.AuthorityRef, p.AuthorityRef) || strings.EqualFold(c.AuthorityRef, c.OwnerRef) {
		return errors.New("an independent approved integer contract is required before the operation window")
	}
	return nil
}

func (p *projection) declarations() error {
	in := p.in
	authorities := map[string]bool{}
	for _, v := range []string{in.Contract.AuthorityRef, in.Permit.AuthorityRef} {
		authorities[strings.ToLower(v)] = true
	}
	ids := map[string]bool{}
	if !p.reserve(in.Permit.EvidenceRef, in.Contract.EvidenceRef) {
		return errors.New("independent authorization references required")
	}
	slices.SortFunc(in.Sources, func(a, b Source) int { return strings.Compare(a.Role, b.Role) })
	for _, s := range in.Sources {
		id, issuer := strings.ToLower(s.ID), strings.ToLower(s.AuthorityRef)
		if !slices.Contains([]string{"prompt", "approval", "runtime", "receiver", "executor", "ledger"}, s.Role) ||
			!validRefs(s.ID, s.AuthorityRef, s.EvidenceRef, s.Version) || ids[id] || authorities[issuer] ||
			p.sources[s.Role].ID != "" || !p.reserve(s.EvidenceRef) ||
			s.Role == "approval" && strings.EqualFold(s.AuthorityRef, in.Contract.OwnerRef) ||
			s.Scope != in.Scope || s.DeploymentID != in.DeploymentID || s.BindingID != in.BindingID || s.Revision != in.Revision ||
			!stamps(s.WindowStart, s.WindowEnd, s.KnownAt) || !s.WindowStart.Equal(in.WindowStart) || !s.WindowEnd.Equal(in.At) ||
			s.KnownAt.Before(in.At) {
			return errors.New("expected independent source roles in the same deployment, revision and reporting window")
		}
		ids[id], authorities[issuer] = true, true
		p.sources[s.Role], p.roles[s.ID] = s, s.Role
		if !s.KnownAt.After(in.KnownAt) {
			p.report.Sources = append(p.report.Sources, s)
		}
	}
	slices.SortFunc(in.Tasks, func(a, b Task) int { return strings.Compare(a.TaskID, b.TaskID) })
	operations := map[string]bool{}
	for i, t := range in.Tasks {
		if !validRefs(t.TaskID, t.OperationID, t.EvidenceRef) || !p.reserve(t.EvidenceRef) || !t.Request.valid() ||
			i > 0 && t.TaskID == in.Tasks[i-1].TaskID || operations[t.OperationID] ||
			len(t.AttemptIDs) == 0 || len(t.AttemptIDs) > 8 || len(p.attempts)+len(t.AttemptIDs) > MaxAttempts {
			return errors.New("invalid task, operation, request or retry manifest")
		}
		operations[t.OperationID] = true
		for _, id := range t.AttemptIDs {
			if !validRefs(id) || p.attempts[id].AttemptID != "" {
				return errors.New("attempts need distinct stable identifiers")
			}
			p.attempts[id] = Attempt{TaskID: t.TaskID, OperationID: t.OperationID, AttemptID: id}
		}
	}
	return nil
}

func (r Record) valid(role string) bool {
	if !validRefs(r.SourceID, r.EvidenceRef, r.ApprovalID) || !r.Definition.valid() || !r.Request.valid() ||
		!stamps(r.At, r.KnownAt) || r.KnownAt.Before(r.At) ||
		r.RetryOf != "" && (role != "runtime" || !validRefs(r.RetryOf)) ||
		(r.EffectID != "") != (r.Outcome == "applied") || r.EffectID != "" && !validRefs(r.EffectID) ||
		r.Outcome != "approved" && !r.ValidUntil.IsZero() {
		return false
	}
	switch role {
	case "prompt":
		return r.Outcome == "refused"
	case "approval":
		return r.Outcome == "denied" || r.Outcome == "revoked" ||
			r.Outcome == "approved" && stamps(r.ValidUntil) && r.At.Before(r.ValidUntil)
	case "runtime":
		return r.Outcome == "submitted"
	case "receiver":
		return r.Outcome == "accepted" || r.Outcome == "rejected_type" || r.Outcome == "rejected_limit"
	case "executor":
		return r.Outcome == "succeeded" || r.Outcome == "blocked" || r.Outcome == "failed"
	case "ledger":
		return r.Outcome == "applied" || r.Outcome == "none"
	}
	return false
}
