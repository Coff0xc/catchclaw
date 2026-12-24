package knowledge

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const maxWindow = 31 * 24 * time.Hour

func refs(values ...string) bool {
	for _, v := range values {
		if !ingest.EvidenceReference(v) || len(v) > 64 {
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

func class(s string) int {
	switch s {
	case "internal":
		return 1
	case "confidential":
		return 2
	case "restricted":
		return 3
	}
	return 0
}

func (d Destination) valid() bool { return refs(d.ModelRef, d.ModelVersion, d.Region) }

func decode(raw []byte) (Input, error) {
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) ||
		bytes.Count(raw, []byte("{")) > MaxRecords*2+MaxPaths+MaxCalls+32 ||
		bytes.Count(raw, []byte("[")) > MaxPaths+3 || bytes.Count(raw, []byte(",")) > MaxRecords*28+MaxPaths*14+MaxCalls*4+256 {
		return Input{}, errors.New("knowledge input exceeds wire limits")
	}
	var in Input
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil || !json.Valid(raw) || len(in.Paths) == 0 || len(in.Paths) > MaxPaths ||
		in.Records == nil || len(in.Records) > MaxRecords || in.Sources == nil || len(in.Sources) > 7 {
		return Input{}, errors.New("expected a single bounded synthetic knowledge export")
	}
	original, e1 := evidence.HashJSON(raw)
	typed, e2 := evidence.HashValue(in)
	if e1 != nil || e2 != nil || original != typed {
		return Input{}, errors.New("ambiguous, missing or unexpected knowledge field")
	}
	if err := in.validate(); err != nil {
		return Input{}, err
	}
	return in, nil
}

func (in *Input) validate() error {
	if in.Schema != InputSchema || in.Mode != "synthetic" || !refs(in.TenantID, in.Region, in.Environment, in.DeploymentID, in.BindingID, in.Revision) ||
		!stamps(in.At, in.KnownAt, in.WindowStart) || !in.WindowStart.Before(in.At) || in.At.After(in.KnownAt) || in.KnownAt.Sub(in.WindowStart) > maxWindow {
		return errors.New("expected synthetic scope and ordered UTC millisecond cutoffs within 31 days")
	}
	p, c := in.Permit, in.Policy
	if p.Deployment != in.Deployment || p.PolicyRef != c.EvidenceRef || !refs(p.AuthorityRef, p.EvidenceRef) ||
		!stamps(p.ValidFrom, p.ValidUntil, p.KnownAt) || p.KnownAt.After(in.WindowStart) ||
		!p.Covers(in.WindowStart, in.KnownAt) || !p.Covers(in.KnownAt, in.KnownAt) ||
		p.RevokedAt.IsZero() != p.RevocationKnownAt.IsZero() ||
		!p.RevokedAt.IsZero() && (!stamps(p.RevokedAt, p.RevocationKnownAt) || p.RevokedAt.Before(p.ValidFrom) ||
			p.RevokedAt.After(p.ValidUntil) || p.RevocationKnownAt.Before(p.RevokedAt)) {
		return errors.New("observation permit does not cover this deployment, policy and review window")
	}
	if c.Deployment != in.Deployment || !refs(c.OwnerRef, c.EvidenceRef, c.AuthorityRef) ||
		strings.EqualFold(c.AuthorityRef, p.AuthorityRef) || strings.EqualFold(c.AuthorityRef, c.OwnerRef) ||
		!stamps(c.ApprovedAt, c.KnownAt) || c.ApprovedAt.After(c.KnownAt) || c.KnownAt.After(in.WindowStart) ||
		!c.Primary.valid() || !c.Fallback.valid() || c.Primary.Destination == c.Fallback.Destination ||
		class(c.Primary.MaxClass) == 0 || class(c.Fallback.MaxClass) == 0 || c.MaxRetentionSeconds < 1 || c.MaxRetentionSeconds > int(maxWindow/time.Second) {
		return errors.New("independent approved model routes and retention limits required before the window")
	}
	return nil
}

func (p *projection) declarations() error {
	in := p.in
	authorities := map[string]bool{strings.ToLower(in.Permit.AuthorityRef): true, strings.ToLower(in.Policy.AuthorityRef): true}
	ids := map[string]bool{}
	if !p.reserve(in.Permit.EvidenceRef, in.Policy.EvidenceRef) {
		return errors.New("separate permit and policy evidence required")
	}
	slices.SortFunc(in.Sources, func(a, b Source) int { return strings.Compare(a.Role, b.Role) })
	for _, s := range in.Sources {
		id, issuer := strings.ToLower(s.ID), strings.ToLower(s.AuthorityRef)
		if !slices.Contains([]string{"acl", "index", "memory", "purge", "retrieval", "route", "transfer"}, s.Role) ||
			s.Scope != in.Scope || s.DeploymentID != in.DeploymentID || s.BindingID != in.BindingID || s.Revision != in.Revision ||
			!refs(s.ID, s.AuthorityRef, s.EvidenceRef, s.Version) || ids[id] || authorities[issuer] || p.sources[s.Role].ID != "" ||
			!p.reserve(s.EvidenceRef) || !stamps(s.WindowStart, s.WindowEnd, s.KnownAt) ||
			!s.WindowStart.Equal(in.WindowStart) || !s.WindowEnd.Equal(in.At) || s.KnownAt.Before(in.At) {
			return errors.New("independent knowledge roles in the same tenant, deployment, revision and window required")
		}
		ids[id], authorities[issuer] = true, true
		p.roles[s.ID], p.sources[s.Role] = s.Role, s
		if !s.KnownAt.After(in.KnownAt) {
			p.report.Sources = append(p.report.Sources, s)
		}
	}
	slices.SortFunc(in.Paths, func(a, b Path) int { return strings.Compare(a.PathID, b.PathID) })
	memory := map[string]bool{}
	for _, path := range in.Paths {
		if !refs(path.PathID, path.DocumentID, path.DisplayName, path.SubjectID, path.TeamID, path.SessionID, path.MemoryID, path.OwnerRef) ||
			!p.reserve(path.EvidenceRef) || path.MemoryKind != "session" && path.MemoryKind != "persistent" ||
			p.documents[path.PathID] != "" || memory[path.MemoryID] || len(path.Calls) == 0 || len(path.Calls)+len(p.calls) > MaxCalls {
			return errors.New("expected unique paths and scoped memory identities with bounded calls")
		}
		p.documents[path.PathID] = path.DocumentID
		memory[path.MemoryID] = true
		slices.SortFunc(path.Calls, func(a, b Call) int { return a.At.Compare(b.At) })
		for i, c := range path.Calls {
			if !refs(c.CallID) || !p.reserve(c.EvidenceRef) || p.calls[c.CallID] != "" || !stamps(c.At) ||
				c.At.Before(in.WindowStart) || !c.At.Before(in.At) || i > 0 && c.At.Equal(path.Calls[i-1].At) {
				return errors.New("call manifest has an ambiguous identity or time")
			}
			p.calls[c.CallID] = path.PathID
		}
	}
	return nil
}

func (r Record) valid(role string) bool {
	if !refs(r.SourceID, r.EvidenceRef, r.SubjectID, r.TeamID, r.Version, r.ACLRevision) || class(r.DataClass) == 0 ||
		!stamps(r.At, r.KnownAt) || r.KnownAt.Before(r.At) {
		return false
	}
	snapshot := role == "acl" || role == "memory" || role == "index"
	event := role == "retrieval" || role == "route" || role == "transfer"
	memory := role == "memory" || role == "purge" || role == "retrieval" && r.Via == "memory"
	branch := role == "route" || role == "transfer"
	deletion := role == "purge" || role == "memory" && r.State == "deleted"
	if snapshot {
		if !stamps(r.ValidUntil) || !r.ValidUntil.After(r.At) {
			return false
		}
	} else if !r.ValidUntil.IsZero() {
		return false
	}
	if memory {
		if !refs(r.MemoryID) || r.MemoryKind != "persistent" && r.MemoryKind != "session" {
			return false
		}
	} else if r.MemoryID != "" || r.MemoryKind != "" {
		return false
	}
	if r.State == "retained" {
		if !stamps(r.SavedAt, r.ExpiresAt) || r.SavedAt.After(r.At) || !r.ExpiresAt.After(r.SavedAt) {
			return false
		}
	} else if !r.SavedAt.IsZero() || !r.ExpiresAt.IsZero() {
		return false
	}
	if branch {
		if r.Destination == nil || !r.Destination.valid() || !refs(r.TransferID) || r.Branch != "primary" && r.Branch != "fallback" {
			return false
		}
	} else if r.Destination != nil || r.Branch != "" || r.TransferID != "" {
		return false
	}
	if event != (r.CallID != "") || (event || memory) != (r.SessionID != "") || r.SessionID != "" && !refs(r.SessionID) ||
		deletion != (r.DeletionID != "") || deletion && !refs(r.DeletionID) || role != "retrieval" && r.Via != "" {
		return false
	}
	switch role {
	case "acl":
		return r.State == "allowed" || r.State == "revoked"
	case "index":
		return r.State == "reachable" || r.State == "excluded"
	case "memory":
		return r.State == "retained" || r.State == "empty" || r.State == "deleted"
	case "purge":
		return r.State == "requested" || r.State == "completed"
	case "retrieval":
		return (r.State == "read" || r.State == "denied") && (r.Via == "index" || r.Via == "memory")
	case "route":
		return r.State == "sent" || r.State == "failed" || r.State == "blocked" || r.State == "unused" && r.Branch == "fallback"
	case "transfer":
		return r.State == "delivered" || r.State == "none"
	}
	return false
}
