package supply

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	PatchRegistrationSchema = "catchclaw.supply-review-registration/v1"
	PatchEvidenceSchema     = "catchclaw.supply-review-evidence/v1"
	PatchReportSchema       = "catchclaw.supply-patch-review/v1"
)

type patchGrant struct {
	AuthorizationRef string    `json:"authorization_ref"`
	NotBefore        time.Time `json:"not_before"`
	ExpiresAt        time.Time `json:"expires_at"`
	Revoked          *bool     `json:"revoked"`
}

func (g patchGrant) valid() bool {
	return ingest.EvidenceReference(g.AuthorizationRef) && !g.NotBefore.IsZero() &&
		g.NotBefore.Before(g.ExpiresAt) && g.Revoked != nil
}

func (g patchGrant) active(at time.Time) bool {
	return g.valid() && !*g.Revoked && !at.Before(g.NotBefore) && at.Before(g.ExpiresAt)
}

func (g patchGrant) covers(start, end time.Time) bool {
	return g.active(start) && g.active(end) && !end.Before(start)
}

type patchSource struct {
	ingest.Source
	patchGrant
}

type patchRegistration struct {
	Schema               string       `json:"schema"`
	TenantID             string       `json:"tenant_id"`
	Region               string       `json:"region"`
	DataClass            string       `json:"data_class"`
	Scope                ingest.Scope `json:"scope"`
	OperatorAuthorityRef string       `json:"operator_authority_ref"`
	patchGrant
	Sources []patchSource `json:"sources"`
}

type PatchCheckpoint struct {
	At      time.Time `json:"at"`
	KnownAt time.Time `json:"known_at"`
}

type patchCapture struct {
	SourceID   string          `json:"source_id"`
	ReceivedAt time.Time       `json:"received_at"`
	Document   json.RawMessage `json:"document"`
}

type patchInput struct {
	Schema        string            `json:"schema"`
	TenantID      string            `json:"tenant_id"`
	Region        string            `json:"region"`
	DataClass     string            `json:"data_class"`
	Scope         ingest.Scope      `json:"scope"`
	MaxAgeSeconds int64             `json:"max_age_seconds"`
	DeploymentID  string            `json:"deployment_id,omitempty"`
	DependencyID  string            `json:"dependency_id,omitempty"`
	AdvisoryID    string            `json:"advisory_id,omitempty"`
	Checkpoints   []PatchCheckpoint `json:"checkpoints"`
	Captures      []patchCapture    `json:"captures"`
}

// exactDocument rejects duplicate/case-aliased authorization metadata and
// requires the documented fields, including explicit revoked booleans.
func exactDocument(raw []byte, dst any) error {
	if err := ingest.DecodeDocument(raw, dst); err != nil {
		return err
	}
	wire, err := evidence.HashJSON(raw)
	if err != nil {
		return err
	}
	typed, err := evidence.HashValue(dst)
	if err != nil || wire != typed {
		return fmt.Errorf("supply review requires exact document fields")
	}
	return nil
}

func sourceRole(schema string) string {
	switch schema {
	case ingest.SupplyInventorySchema:
		return "inventory"
	case ingest.SupplyRuntimeSchema:
		return "runtime"
	case ingest.SupplyAdvisorySchema, ingest.SupplyAdvisoryV2Schema:
		return "vendor"
	default:
		return ""
	}
}

func parsePatchRegistration(raw []byte, now time.Time) (patchRegistration, error) {
	var r patchRegistration
	if exactDocument(raw, &r) != nil || r.Schema != PatchRegistrationSchema || now.IsZero() ||
		!ingest.EvidenceReference(r.TenantID) || !ingest.EvidenceReference(r.Region) ||
		!ingest.EvidenceReference(r.Scope.Environment) || !ingest.EvidenceReference(r.Scope.Connector) ||
		!ingest.EvidenceReference(r.OperatorAuthorityRef) || !r.active(now) ||
		(r.DataClass != "synthetic" && r.DataClass != "field") || len(r.Sources) == 0 || len(r.Sources) > 3 {
		return r, fmt.Errorf("active local supply review registration required")
	}
	ids, roles := map[string]bool{}, map[string]bool{}
	for _, s := range r.Sources {
		role := sourceRole(s.Schema)
		if !ingest.EvidenceReference(s.ID) || !ingest.EvidenceReference(s.AuthorityRef) || s.Scope != r.Scope ||
			role == "" || ids[s.ID] || roles[role] || !s.valid() ||
			s.NotBefore.Before(r.NotBefore) || s.ExpiresAt.After(r.ExpiresAt) {
			return r, fmt.Errorf("invalid supply review source registration")
		}
		ids[s.ID], roles[role] = true, true
	}
	return r, nil
}

// ValidatePatchRegistration checks the operator's review grant before a
// local application's evidence file is opened. Each producer grant is
// checked again before its embedded capture is normalized.
func ValidatePatchRegistration(raw []byte, now time.Time) error {
	_, err := parsePatchRegistration(raw, now.UTC())
	return err
}

func parsePatchInput(raw []byte, r patchRegistration, now time.Time) (patchInput, error) {
	var in patchInput
	if exactDocument(raw, &in) != nil || in.Schema != PatchEvidenceSchema || in.TenantID != r.TenantID ||
		in.Region != r.Region || in.Scope != r.Scope || in.DataClass != r.DataClass ||
		in.MaxAgeSeconds < 1 || in.MaxAgeSeconds > 366*24*60*60 ||
		!optionalReference(in.DeploymentID) || !optionalReference(in.DependencyID) || !optionalReference(in.AdvisoryID) ||
		len(in.Checkpoints) == 0 || len(in.Checkpoints) > 32 || in.Captures == nil || len(in.Captures) > 256 {
		return in, fmt.Errorf("invalid supply review evidence scope, limits or checkpoints")
	}
	for i, point := range in.Checkpoints {
		if !r.covers(point.At, point.KnownAt) || point.KnownAt.After(now) ||
			i > 0 && (!in.Checkpoints[i-1].At.Before(point.At) || in.Checkpoints[i-1].KnownAt.After(point.KnownAt)) {
			return in, fmt.Errorf("review checkpoints must be authorized and ordered")
		}
	}
	return in, nil
}

func (r patchRegistration) policy() ingest.Policy {
	p := ingest.Policy{Schema: ingest.PolicySchema, TenantID: r.TenantID, Region: r.Region,
		DataClass: r.DataClass, Purpose: ingest.SupplyReviewPurpose, OutputDir: "in-memory"}
	for _, s := range r.Sources {
		p.Sources = append(p.Sources, s.Source)
	}
	return p
}
