// Package localreview validates operator-provided local review registrations,
// source windows and evidence receipts. Each domain fixes its own narrow
// purpose, source-role contract and ingest functions.
package localreview

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type Profile struct {
	Purpose            string
	RegistrationSchema string
	EvidenceSchema     string
	Role               func(schema string) string
	Authorize          func(ingest.Policy, string, string) (ingest.Route, error)
	Normalize          func(ingest.Route, []byte, time.Time) (ingest.Batch, error)
}

type Grant struct {
	AuthorizationRef string    `json:"authorization_ref"`
	NotBefore        time.Time `json:"not_before"`
	ExpiresAt        time.Time `json:"expires_at"`
	Revoked          *bool     `json:"revoked"`
}

func (g Grant) valid() bool {
	return ingest.EvidenceReference(g.AuthorizationRef) && !g.NotBefore.IsZero() &&
		g.NotBefore.Before(g.ExpiresAt) && g.Revoked != nil
}

func (g Grant) active(at time.Time) bool {
	return g.valid() && !*g.Revoked && !at.Before(g.NotBefore) && at.Before(g.ExpiresAt)
}

func (g Grant) covers(start, end time.Time) bool {
	return g.active(start) && g.active(end) && !end.Before(start)
}

type SourceGrant struct {
	ingest.Source
	Grant
}

type Registration struct {
	Schema               string       `json:"schema"`
	TenantID             string       `json:"tenant_id"`
	Region               string       `json:"region"`
	DataClass            string       `json:"data_class"`
	Scope                ingest.Scope `json:"scope"`
	OperatorAuthorityRef string       `json:"operator_authority_ref"`
	Grant
	Sources []SourceGrant `json:"sources"`
}

type Checkpoint struct {
	At      time.Time `json:"at"`
	KnownAt time.Time `json:"known_at"`
}

type Capture struct {
	SourceID   string          `json:"source_id"`
	ReceivedAt time.Time       `json:"received_at"`
	Document   json.RawMessage `json:"document"`
}

type Dataset struct {
	Schema        string       `json:"schema"`
	TenantID      string       `json:"tenant_id"`
	Region        string       `json:"region"`
	DataClass     string       `json:"data_class"`
	Scope         ingest.Scope `json:"scope"`
	MaxAgeSeconds int64        `json:"max_age_seconds"`
	Checkpoints   []Checkpoint `json:"checkpoints"`
	Captures      []Capture    `json:"captures"`
}

// ExactDocument requires the documented fields and rejects duplicate or
// case-aliased authorization metadata.
func ExactDocument(raw []byte, dst any) error {
	if err := ingest.DecodeDocument(raw, dst); err != nil {
		return err
	}
	wire, err := evidence.HashJSON(raw)
	if err != nil {
		return err
	}
	typed, err := evidence.HashValue(dst)
	if err != nil || wire != typed {
		return fmt.Errorf("local review requires exact document fields")
	}
	return nil
}

func ParseRegistration(raw []byte, now time.Time, profile Profile) (Registration, error) {
	var r Registration
	if ExactDocument(raw, &r) != nil || r.Schema != profile.RegistrationSchema || now.IsZero() ||
		!ingest.EvidenceReference(r.TenantID) || !ingest.EvidenceReference(r.Region) ||
		!ingest.EvidenceReference(r.Scope.Environment) || !ingest.EvidenceReference(r.Scope.Connector) ||
		!ingest.EvidenceReference(r.OperatorAuthorityRef) || !r.active(now) ||
		(r.DataClass != "synthetic" && r.DataClass != "field") || len(r.Sources) == 0 || len(r.Sources) > 3 {
		return r, fmt.Errorf("active local review registration required")
	}
	ids, roles := map[string]bool{}, map[string]bool{}
	for _, s := range r.Sources {
		role := profile.Role(s.Schema)
		if !ingest.EvidenceReference(s.ID) || !ingest.EvidenceReference(s.AuthorityRef) || s.Scope != r.Scope ||
			role == "" || ids[s.ID] || roles[role] || !s.valid() ||
			s.NotBefore.Before(r.NotBefore) || s.ExpiresAt.After(r.ExpiresAt) {
			return r, fmt.Errorf("invalid local review source registration")
		}
		ids[s.ID], roles[role] = true, true
	}
	return r, nil
}

func ValidateDataset(in Dataset, r Registration, now time.Time, profile Profile) error {
	if in.Schema != profile.EvidenceSchema || in.TenantID != r.TenantID || in.Region != r.Region || in.Scope != r.Scope ||
		in.DataClass != r.DataClass || in.MaxAgeSeconds < 1 || in.MaxAgeSeconds > 366*24*60*60 ||
		len(in.Checkpoints) == 0 || len(in.Checkpoints) > 32 || in.Captures == nil || len(in.Captures) > 256 {
		return fmt.Errorf("invalid local review evidence scope, limits or checkpoints")
	}
	for i, point := range in.Checkpoints {
		if !r.covers(point.At, point.KnownAt) || point.KnownAt.After(now) ||
			i > 0 && (!in.Checkpoints[i-1].At.Before(point.At) || in.Checkpoints[i-1].KnownAt.After(point.KnownAt)) {
			return fmt.Errorf("review checkpoints must be authorized and ordered")
		}
	}
	return nil
}

func (r Registration) Policy(purpose string) ingest.Policy {
	p := ingest.Policy{Schema: ingest.PolicySchema, TenantID: r.TenantID, Region: r.Region,
		DataClass: r.DataClass, Purpose: purpose, OutputDir: "in-memory"}
	for _, s := range r.Sources {
		p.Sources = append(p.Sources, s.Source)
	}
	return p
}
