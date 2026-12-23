package ingest

const (
	SupplyInventorySchema = "catchclaw.supply-inventory-export/v1"
	SupplyRuntimeSchema   = "catchclaw.supply-runtime-export/v1"
	SupplyAdvisorySchema  = "catchclaw.supply-advisory-export/v1"
	SupplyBusinessSchema  = "catchclaw.supply-business-export/v1"
	SupplyInventoryKind   = "supply_dependency"
	SupplyRuntimeKind     = "supply_deployed_revision"
	SupplyAdvisoryKind    = "supply_vendor_advisory"
	SupplyBusinessKind    = "supply_business_check"
)

type SupplySlot struct {
	DeploymentID string `json:"deployment_id"`
	DependencyID string `json:"dependency_id"`
}

func (s SupplySlot) valid() bool {
	return EvidenceReference(s.DeploymentID) && EvidenceReference(s.DependencyID)
}

type SupplyBinding struct {
	SupplySlot
	BindingID string `json:"binding_id"`
}

func (b SupplyBinding) Valid() bool { return b.valid() && EvidenceReference(b.BindingID) }

// SupplyComponent is an exact identity assigned by a scoped inventory. Display
// names and version aliases are insufficient to establish equivalence.
type SupplyComponent struct {
	Kind      string `json:"component_kind"`
	Publisher string `json:"publisher_ref"`
	Product   string `json:"product_ref"`
	Origin    string `json:"origin_ref"`
}

func (c SupplyComponent) Valid() bool {
	return (c.Kind == "model" || c.Kind == "mcp_service" || c.Kind == "plugin") &&
		EvidenceReference(c.Publisher) && EvidenceReference(c.Product) && EvidenceReference(c.Origin)
}

type SupplyDependency struct {
	SupplyBinding
	SupplyComponent
	OwnerRef string `json:"owner_ref"`
}

func (d SupplyDependency) Valid() bool {
	return d.SupplyBinding.Valid() && d.SupplyComponent.Valid() && EvidenceReference(d.OwnerRef)
}

type SupplyRuntime struct {
	SupplyBinding
	SupplyComponent
	EffectiveRevision string `json:"effective_revision"`
	ResolvedVersion   string `json:"resolved_version,omitempty"`
}

func (r SupplyRuntime) Valid() bool {
	return r.SupplyBinding.Valid() && r.SupplyComponent.Valid() && EvidenceReference(r.EffectiveRevision) &&
		(r.ResolvedVersion == "" || EvidenceReference(r.ResolvedVersion))
}

type SupplyRelease struct {
	Version string `json:"version"`
	State   string `json:"state"`
}

type SupplyBusinessCheck struct {
	SupplyBinding
	SupplyComponent
	EffectiveRevision string `json:"effective_revision"`
	ResolvedVersion   string `json:"resolved_version"`
	CheckRef          string `json:"check_ref"`
	Outcome           string `json:"outcome"`
}

func (c SupplyBusinessCheck) Valid() bool {
	return c.SupplyBinding.Valid() && c.SupplyComponent.Valid() && EvidenceReference(c.EffectiveRevision) &&
		EvidenceReference(c.ResolvedVersion) && EvidenceReference(c.CheckRef) &&
		(c.Outcome == "passed" || c.Outcome == "failed" || c.Outcome == "unknown")
}

type SupplyAdvisory struct {
	SupplyComponent
	AdvisoryID string          `json:"advisory_id"`
	Status     string          `json:"status"`
	Releases   []SupplyRelease `json:"releases"`
}

func (a SupplyAdvisory) Valid() bool {
	if !a.SupplyComponent.Valid() || !EvidenceReference(a.AdvisoryID) {
		return false
	}
	if a.Status == "withdrawn" {
		return len(a.Releases) == 0
	}
	if a.Status != "active" || len(a.Releases) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, release := range a.Releases {
		if !EvidenceReference(release.Version) || seen[release.Version] ||
			(release.State != "affected" && release.State != "fixed" && release.State != "unaffected") {
			return false
		}
		seen[release.Version] = true
	}
	return true
}

func supplyInventoryRecords(x export) ([]record, error) {
	return snapshotProjection(x, SupplyInventoryKind, func(v struct {
		recordMetadata
		SupplyDependency
	}) (recordMetadata, bool) {
		return v.recordMetadata, v.Valid()
	})
}

func supplyRuntimeRecords(x export) ([]record, error) {
	return snapshotProjection(x, SupplyRuntimeKind, func(v struct {
		recordMetadata
		SupplyRuntime
	}) (recordMetadata, bool) {
		return v.recordMetadata, v.Valid()
	})
}

func supplyAdvisoryRecords(x export) ([]record, error) {
	return snapshotProjection(x, SupplyAdvisoryKind, func(v struct {
		recordMetadata
		SupplyAdvisory
	}) (recordMetadata, bool) {
		return v.recordMetadata, v.Valid()
	})
}

func supplyBusinessRecords(x export) ([]record, error) {
	return snapshotProjection(x, SupplyBusinessKind, func(v struct {
		recordMetadata
		SupplyBusinessCheck
	}) (recordMetadata, bool) {
		return v.recordMetadata, v.Valid()
	})
}
