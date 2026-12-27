package ingest

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	SupplyReviewPurpose    = "supply_advisory_review"
	SupplyAdvisoryV2Schema = "catchclaw.supply-advisory-export/v2"
	SupplyAdvisoryV2Kind   = "supply_vendor_advisory_v2"
	ExactVersionScheme     = "exact"
	NumericVersionScheme   = "numeric_triplet"
)

// AuthorizeSupplyReview restricts the local read-only review route. The review
// entry point separately checks the operator and producer authorization
// windows; this does not authorize risk import, runtime intake or actions.
func (p Policy) AuthorizeSupplyReview(sourceID, destinationRegion string) (Route, error) {
	return p.authorizeLocalReview(sourceID, destinationRegion, SupplyReviewPurpose,
		SupplyInventorySchema, SupplyRuntimeSchema, SupplyAdvisorySchema, SupplyAdvisoryV2Schema)
}

func (p Policy) authorizeLocalReview(sourceID, destinationRegion, purpose string, formats ...string) (Route, error) {
	if p.Schema != PolicySchema || !EvidenceReference(p.TenantID) || !EvidenceReference(p.Region) ||
		p.Purpose != purpose || (p.DataClass != "synthetic" && p.DataClass != "field") {
		return Route{}, failure("use_denied", "local review registration required")
	}
	route, err := p.registeredRoute(sourceID, destinationRegion)
	if err != nil {
		return Route{}, err
	}
	s := route.source
	if !EvidenceReference(s.ID) || !EvidenceReference(s.Scope.Environment) || !EvidenceReference(s.Scope.Connector) ||
		!EvidenceReference(s.AuthorityRef) {
		return Route{}, failure("invalid_policy", "local review requires explicit source identity and authority")
	}
	if slices.Contains(formats, s.Schema) {
		return route, nil
	}
	return Route{}, failure("source_denied", "format is outside the local review")
}

func NormalizeSupplyReview(route Route, data []byte, receivedAt time.Time) (Batch, error) {
	return normalizeLocalReview(route, data, receivedAt, SupplyReviewPurpose)
}

func normalizeLocalReview(route Route, data []byte, receivedAt time.Time, purpose string) (Batch, error) {
	if route.purpose != purpose || receivedAt.IsZero() {
		return Batch{}, failure("invalid_context", "authorized local route and receipt clock required")
	}
	var document map[string]any
	if len(data) > MaxInputBytes || !utf8.Valid(data) || json.Unmarshal(data, &document) != nil || !runtimeShape(document, 0) {
		return Batch{}, failure("invalid_export", "expected one bounded local review export with exact field names")
	}
	batch, err := Normalize(route, data, receivedAt)
	if err != nil {
		return Batch{}, err
	}
	if batch.Run.StartedAt == nil || batch.Run.EndedAt == nil || batch.Run.EndedAt.After(receivedAt) {
		return Batch{}, failure("invalid_time", "local review collection must end by receipt")
	}
	return batch, nil
}

// SupplyVersionSelector describes either an exact opaque version or an
// explicitly bounded numeric interval (inclusive start, exclusive end).
// There is no normalization of aliases, prereleases or other version dialects.
type SupplyVersionSelector struct {
	Version      string `json:"version,omitempty"`
	MinInclusive string `json:"min_inclusive,omitempty"`
	MaxExclusive string `json:"max_exclusive,omitempty"`
}

func (s SupplyVersionSelector) Valid(scheme string) bool {
	if scheme != ExactVersionScheme && scheme != NumericVersionScheme {
		return false
	}
	if s.Version != "" {
		return EvidenceReference(s.Version) && s.MinInclusive == "" && s.MaxExclusive == ""
	}
	if scheme != NumericVersionScheme {
		return false
	}
	minimum, minOK := numericVersion(s.MinInclusive)
	maximum, maxOK := numericVersion(s.MaxExclusive)
	return minOK && maxOK && compareVersion(minimum, maximum) < 0
}

// Matches distinguishes a proven nonmatch from an unorderable version on an
// interval. Exact statements always use literal equality.
func (s SupplyVersionSelector) Matches(version string) (matches, comparable bool) {
	if s.Version != "" {
		return s.Version == version, true
	}
	v, ok := numericVersion(version)
	minimum, minOK := numericVersion(s.MinInclusive)
	maximum, maxOK := numericVersion(s.MaxExclusive)
	if !ok || !minOK || !maxOK || compareVersion(minimum, maximum) >= 0 {
		return false, false
	}
	return compareVersion(minimum, v) <= 0 && compareVersion(v, maximum) < 0, true
}

func numericVersion(value string) ([3]uint64, bool) {
	var version [3]uint64
	parts := strings.Split(value, ".")
	if len(parts) != len(version) || len(value) > 62 {
		return version, false
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return version, false
		}
		version[i] = n
	}
	return version, true
}

func compareVersion(a, b [3]uint64) int {
	for i := range a {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

type SupplyVersionStatement struct {
	SupplyVersionSelector
	State string `json:"state"`
}

type SupplyPatchStatement struct {
	AppliesTo     SupplyVersionSelector `json:"applies_to"`
	TargetVersion string                `json:"target_version"`
	PatchRef      string                `json:"patch_ref"`
	Availability  string                `json:"availability"`
}

// SupplyAdvisoryV2 is a typed local statement from an independently
// registered vendor. It deliberately contains no instructions or executable
// payload. References are opaque source identifiers.
type SupplyAdvisoryV2 struct {
	SupplyComponent
	AdvisoryID    string                   `json:"advisory_id"`
	NoticeRef     string                   `json:"notice_ref"`
	Status        string                   `json:"status"`
	VersionScheme string                   `json:"version_scheme"`
	Statements    []SupplyVersionStatement `json:"statements"`
	Patches       []SupplyPatchStatement   `json:"patches,omitempty"`
}

func (a SupplyAdvisoryV2) Valid() bool {
	if !a.SupplyComponent.Valid() || !EvidenceReference(a.AdvisoryID) || !EvidenceReference(a.NoticeRef) ||
		(a.VersionScheme != ExactVersionScheme && a.VersionScheme != NumericVersionScheme) ||
		len(a.Statements) > 256 || len(a.Patches) > 128 {
		return false
	}
	if a.Status == "withdrawn" {
		return len(a.Statements) == 0 && len(a.Patches) == 0
	}
	if a.Status != "active" || len(a.Statements) == 0 {
		return false
	}
	for _, statement := range a.Statements {
		if !statement.Valid(a.VersionScheme) || (statement.State != "affected" &&
			statement.State != "fixed" && statement.State != "unaffected" && statement.State != "under_investigation") {
			return false
		}
	}
	for _, patch := range a.Patches {
		if !patch.AppliesTo.Valid(a.VersionScheme) || !EvidenceReference(patch.TargetVersion) ||
			!EvidenceReference(patch.PatchRef) || (patch.Availability != "available" && patch.Availability != "withdrawn" &&
			patch.Availability != "unknown") {
			return false
		}
	}
	return true
}

func supplyAdvisoryV2Records(x export) ([]record, error) {
	return snapshotProjection(x, SupplyAdvisoryV2Kind, func(v struct {
		recordMetadata
		SupplyAdvisoryV2
	}) (recordMetadata, bool) {
		return v.recordMetadata, v.Valid()
	})
}
