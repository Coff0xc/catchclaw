package caseimpact

import (
	"bytes"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func refs(values ...string) bool {
	for _, v := range values {
		if !ingest.EvidenceReference(v) {
			return false
		}
	}
	return true
}

func validWindow(w catalog.Window) bool {
	if w.KnownAt.IsZero() || w.ValidFrom.IsZero() || !w.ValidFrom.Before(w.ValidUntil) {
		return false
	}
	if w.RevokedAt.IsZero() {
		return w.RevocationKnownAt.IsZero()
	}
	return !w.RevokedAt.Before(w.ValidFrom) && !w.RevokedAt.After(w.ValidUntil) && !w.RevocationKnownAt.Before(w.RevokedAt)
}

func (b Backend) valid() bool {
	return refs(b.DeploymentID, b.Deployment.SourceID, b.Deployment.BindingID, b.Deployment.ExternalRef) && evidence.IsHash(b.DeploymentKey)
}

func (a Approval) valid() bool {
	if !validWindow(a.Window) || !a.Backend.valid() || !evidence.IsHash(a.CaseDigest) ||
		!evidence.IsHash(a.ObservationRef) || !evidence.IsHash(a.SourceRunRef) || !refs(a.CaseID, a.AssetID,
		a.AssetEvidence, a.AssetAuthority, a.Endpoint.SourceID, a.Endpoint.ExternalRef, a.Endpoint.BindingID, a.Connector, a.LocalDeployment, a.Revision, a.SourceID,
		a.MappingRef, a.AuthorityRef, a.EvidenceRef, a.Attestor.SourceID, a.Attestor.Connector, a.Attestor.Authority) {
		return false
	}
	if a.RouteRef != "" {
		return refs(a.RouteRef) && a.DependencyID == "" && a.AdvisoryID == "" && a.Version == ""
	}
	return refs(a.DependencyID, a.AdvisoryID, a.Version)
}

func (w Witness) valid() bool {
	if !w.Backend.valid() || w.At.IsZero() || w.KnownAt.Before(w.At) ||
		!refs(w.PermitRef, w.CaseID, w.LocalDeployment, w.BindingID, w.Revision, w.SourceID, w.Connector, w.AuthorityRef, w.EvidenceRef,
			w.AgentID, w.TaskID, w.OperationID, w.CallID, w.GrantID, w.Tool, w.Target, w.RuntimeRef, w.MappingID) || w.MappingRevision < 1 {
		return false
	}
	if w.RouteRef != "" {
		return refs(w.RouteRef) && w.DependencyID == "" && w.Version == ""
	}
	return refs(w.DependencyID, w.Version)
}

func decode(raw []byte, assets catalog.Report) (Input, error) {
	var in Input
	if len(raw) > 4<<20 || !utf8.Valid(raw) || bytes.Count(raw, []byte("{")) > 16384 || bytes.Count(raw, []byte("[")) > 3 ||
		ingest.DecodeDocument(raw, &in) != nil || in.Schema != InputSchema || in.Mode != "synthetic" ||
		in.Scope != assets.Scope || !in.At.Equal(assets.At) || !in.KnownAt.Equal(assets.KnownAt) ||
		in.Approvals == nil || in.Witnesses == nil || len(in.Approvals) > MaxCases || len(in.Witnesses) > MaxWitnesses {
		return Input{}, errors.New("expected one bounded synthetic impact mapping with matching scope and cutoffs")
	}
	wire, e1 := evidence.HashJSON(raw)
	typed, e2 := evidence.HashValue(in)
	if e1 != nil || e2 != nil || wire != typed {
		return Input{}, errors.New("ambiguous or unexpected case impact fields")
	}
	for _, a := range in.Approvals {
		if !a.valid() {
			return Input{}, errors.New("incomplete case mapping or inspection window")
		}
	}
	for _, w := range in.Witnesses {
		if !w.valid() || w.Scope != in.Scope {
			return Input{}, errors.New("invalid or out-of-scope call witness")
		}
	}
	return in, nil
}

func (p *projection) approved(a Anchor, permit Approval, b catalog.Binding) string {
	if permit.Selection != a.Selection || a.Conflict || !refs(a.OwnerRef, a.Revision, a.AssetEvidence) ||
		a.Scope != p.in.Scope || a.ObservedAt.IsZero() || a.ObservedAt.After(a.At) || a.At.After(p.in.At) ||
		a.KnownAt.Before(a.At) || a.KnownAt.After(permit.KnownAt) || a.FreshUntil.Before(p.in.At) ||
		!b.Covers(a.ObservedAt, p.in.KnownAt) || b.KnownAt.After(permit.KnownAt) {
		return "case_selection_changed"
	}
	// Require a fresh catalog observation for this binding as well as
	// the case's own read-back. A changed version under an unchanged
	// deployment ID cannot borrow the earlier observation.
	// Attributes are grouped by source and asset. If two bindings share that key,
	// this report cannot prove which incarnation supplied the revision.
	for _, other := range p.assets.Bindings {
		if other.SourceID == b.SourceID && other.AssetID == a.AssetID && other.Endpoint != b.Endpoint {
			return "case_binding_unverified"
		}
	}
	for _, src := range p.assets.Sources {
		if src.ID == b.SourceID && (src.At.Before(a.ObservedAt) || src.Authority != a.AssetAuthority || !b.Covers(src.At, p.in.KnownAt)) {
			return "case_revision_mismatch"
		}
	}
	observed := false
	for _, asset := range p.assets.Assets {
		if asset.ID != a.AssetID {
			continue
		}
		prefix := b.SourceID + "/"
		observed = asset.Owner == a.OwnerRef && asset.Attributes[prefix+"identity_verified"] == "yes" &&
			asset.Attributes[prefix+"revision"] == a.Revision &&
			(a.Kind != "supply" || asset.Attributes[prefix+"resolved_version"] == a.Version)
	}
	if !observed {
		return "case_revision_mismatch"
	}
	m := p.in.Mapping.Permit
	if permit.Deployment != m.Deployment || permit.DeploymentID != p.native.DeploymentID || permit.DeploymentKey != p.native.DeploymentKey ||
		permit.MappingRef != m.EvidenceRef || a.Kind == "supply" && a.AssetID != permit.DeploymentID ||
		a.Kind == "ingress" && a.RouteRef == "" || a.Kind != "ingress" && a.Kind != "supply" {
		return "case_binding_unverified"
	}
	if !permit.Covers(p.in.At, p.in.KnownAt) || !permit.Covers(p.in.KnownAt, p.in.KnownAt) || !permit.Covers(a.ObservedAt, p.in.KnownAt) ||
		!permit.Covers(a.At, p.in.KnownAt) || !m.Covers(a.ObservedAt, p.in.KnownAt) {
		return "case_permit_inactive"
	}
	issuer, attestor := permit.AuthorityRef, permit.Attestor
	for _, original := range a.Authorities {
		if strings.EqualFold(original, issuer) || strings.EqualFold(original, attestor.Authority) {
			return "case_authority_conflict"
		}
	}
	for _, id := range a.SourceIDs {
		if strings.EqualFold(id, attestor.SourceID) {
			return "case_authority_conflict"
		}
	}
	if strings.EqualFold(issuer, attestor.Authority) || p.authorities[lower(issuer)] || p.authorities[lower(attestor.Authority)] ||
		p.sources[lower(attestor.SourceID)] || p.connectors[lower(attestor.Connector)] ||
		strings.EqualFold(a.Connector, attestor.Connector) || strings.EqualFold(a.SourceID, attestor.SourceID) ||
		p.conflicts[lower(permit.EvidenceRef)] {
		return "case_authority_conflict"
	}
	return ""
}

func lower(value string) string { return strings.ToLower(value) }

func (p *projection) authority(events delegation.Report) {
	p.authorities = map[string]bool{lower(p.in.Mapping.Permit.AuthorityRef): true}
	p.sources = map[string]bool{}
	p.connectors = map[string]bool{lower(events.Connector): true}
	for _, s := range p.assets.Sources {
		p.authorities[lower(s.Authority)] = true
		p.sources[lower(s.ID)] = true
		p.connectors[lower(s.Connector)] = true
	}
	for _, s := range events.Sources {
		p.authorities[lower(s.AuthorityRef)] = true
		p.sources[lower(s.SourceID)] = true
	}
}
