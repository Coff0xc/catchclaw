package workbench

import (
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/caseimpact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

// The workbench, not the mapping document, reconstructs the exact
// connector-local case identity from a validated native report.
func (w snapshot) caseAnchor(assets catalog.Report, link assetLink) (caseimpact.Anchor, bool) {
	c := w.byID[link.CaseID]
	if c == nil || !caseVisibleAt(c, assets.At, assets.KnownAt) || c.Scope.TenantID != assets.TenantID ||
		c.Scope.Region != assets.Region || c.Scope.Environment != assets.Environment || c.Kind != "ingress" && c.Kind != "supply" {
		return caseimpact.Anchor{}, false
	}
	e := c.Events[0]
	a := caseimpact.Anchor{Kind: c.Kind, OwnerRef: c.Owner, Scope: assets.Scope, Artifact: e.Artifact, At: e.At, KnownAt: e.KnownAt,
		Conflict: c.Lifecycle == nil || c.Lifecycle.Conflict}
	a.AssetEvidence = link.Evidence
	a.CaseID, a.CaseDigest, a.AssetID, a.Connector = c.ID, w.caseHistoryDigest(c), link.AssetID, c.Scope.Connector
	for _, b := range assets.Bindings {
		if b.AssetID != a.AssetID || b.Evidence != a.AssetEvidence {
			continue
		}
		if a.Endpoint.SourceID != "" {
			return caseimpact.Anchor{}, false
		}
		a.Endpoint, a.RouteRef, a.DependencyID, a.AdvisoryID = b.Endpoint, b.RouteRef, b.DependencyID, b.AdvisoryID
	}
	if a.Endpoint.SourceID == "" || a.CaseDigest == "" {
		return caseimpact.Anchor{}, false
	}
	for _, src := range assets.Sources {
		if src.ID == a.Endpoint.SourceID {
			a.AssetAuthority = src.Authority
		}
	}
	original := w.Artifacts[e.Artifact]
	var header struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(original.Raw, &header) != nil {
		return caseimpact.Anchor{}, false
	}
	// A compound report can contain an older baseline and a successful
	// repair. Never attach their version to the current rollback.
	var accepted bool
	switch header.Schema {
	case "catchclaw.ingress-risk/v1":
		var r perimeter.Report
		accepted = json.Unmarshal(original.Raw, &r) == nil && ingressAnchor(&a, original, r)
	case "catchclaw.ingress-verification/v1":
		var v perimeter.Verification
		if json.Unmarshal(original.Raw, &v) != nil {
			return caseimpact.Anchor{}, false
		}
		r := v.Readback
		if v.FollowUp != nil {
			r = *v.FollowUp
		}
		accepted = ingressAnchor(&a, original, r)
		observeSource(&a, v.BusinessSource)
	case "catchclaw.supply-risk/v1":
		var r supply.Report
		accepted = json.Unmarshal(original.Raw, &r) == nil && supplyAnchor(&a, original, r)
	case "catchclaw.supply-verification/v1":
		var v supply.Verification
		if json.Unmarshal(original.Raw, &v) != nil {
			return caseimpact.Anchor{}, false
		}
		r := v.Readback
		if v.FollowUp != nil {
			r = *v.FollowUp
		}
		accepted = supplyAnchor(&a, original, r)
		observeSource(&a, v.Business.Coverage)
	}
	return a, accepted
}

func ingressAnchor(a *caseimpact.Anchor, file Artifact, r perimeter.Report) bool {
	if a.Kind != "ingress" || !r.At.Equal(a.At) || !r.KnownAt.Equal(a.KnownAt) {
		return false
	}
	for _, f := range r.Findings {
		if f.EndpointID != a.Endpoint.ExternalRef || f.Asset == nil || f.Asset.BindingID != a.Endpoint.BindingID || f.Asset.RouteRef != a.RouteRef {
			continue
		}
		id, err := ingressEntry(file, r, f).key.id()
		if err != nil || id != a.CaseID {
			continue
		}
		a.LocalDeployment = f.Asset.DeploymentID
		if f.Gateway == nil || f.Gateway.IngressBinding != f.Asset.IngressBinding || f.Asset.Protocol != "mcp" ||
			f.External == nil || f.External.IngressBinding != f.Asset.IngressBinding || f.Decision != "expected" && f.Decision != "confirmed_risk" {
			a.Conflict = true
			return true
		}
		a.Revision = f.Gateway.EffectiveRevision
		observeCase(a, "gateway", r.MaxAgeMS, r.Coverage, f.Evidence)
		return true
	}
	return false
}

func supplyAnchor(a *caseimpact.Anchor, file Artifact, r supply.Report) bool {
	if a.Kind != "supply" || !r.At.Equal(a.At) || !r.KnownAt.Equal(a.KnownAt) {
		return false
	}
	for _, f := range r.Findings {
		d := f.Dependency
		if f.DeploymentID != a.Endpoint.ExternalRef || d == nil || d.BindingID != a.Endpoint.BindingID ||
			f.AdvisoryID != a.AdvisoryID || f.DependencyID != a.DependencyID {
			continue
		}
		id, err := supplyEntry(file, r, f).key.id()
		if err != nil || id != a.CaseID {
			continue
		}
		a.LocalDeployment = f.DeploymentID
		if f.Runtime == nil || f.Runtime.SupplyBinding != d.SupplyBinding || f.Runtime.SupplyComponent != d.SupplyComponent ||
			f.Advisory == nil || f.Advisory.SupplyComponent != d.SupplyComponent || f.Advisory.AdvisoryID != a.AdvisoryID ||
			f.Runtime.ResolvedVersion == "" || d.Kind != "mcp_service" || f.Advisory.Status != "active" ||
			f.Decision != "affected" && f.Decision != "fixed" && f.Decision != "unaffected" {
			a.Conflict = true
			return true
		}
		a.Revision, a.Version = f.Runtime.EffectiveRevision, f.Runtime.ResolvedVersion
		observeCase(a, "runtime", r.MaxAgeMS, r.Coverage, f.Evidence)
		return true
	}
	return false
}

func observeCase(a *caseimpact.Anchor, role string, maxAgeMS int64, coverage []sourceview.Coverage, rows []sourceview.Citation) {
	age := time.Duration(maxAgeMS) * time.Millisecond
	if age <= 0 || age.Milliseconds() != maxAgeMS {
		a.Conflict = true
		return
	}
	for _, s := range coverage {
		observeSource(a, s)
		if s.Role == role && s.State == "reported" {
			a.SourceID, a.SourceRunRef = s.SourceID, s.SourceRun
		}
	}
	for _, row := range rows {
		a.References = append(a.References, row.Observation)
		horizon := row.ObservedAt.Add(age)
		if a.FreshUntil.IsZero() || horizon.Before(a.FreshUntil) {
			a.FreshUntil = horizon
		}
		if row.Role == role && row.SourceRun == a.SourceRunRef {
			if a.ObservationRef != "" {
				a.Conflict = true
			}
			a.ObservationRef, a.ObservedAt = row.Observation, row.ObservedAt
		}
	}
	if a.SourceID == "" || a.ObservationRef == "" {
		a.Conflict = true
	}
}

func observeSource(a *caseimpact.Anchor, s sourceview.Coverage) {
	if s.AuthorityRef != "" {
		a.Authorities = append(a.Authorities, s.AuthorityRef)
	}
	if s.SourceID != "" {
		a.SourceIDs = append(a.SourceIDs, s.SourceID)
	}
	if s.SourceRun != "" {
		a.References = append(a.References, s.SourceRun)
	}
}
