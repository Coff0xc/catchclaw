// Package assetreview identifies evidence that still needs operator review in
// already authorized asset inventory. Its items describe evidence status only.
package assetreview

import (
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	RuleVersion          = "catchclaw.asset-evidence-review/v1"
	confirmedOwnerStatus = "active"
	retiredLifecycle     = "retired"
	unknownLifecycle     = "unknown"
	needsEvidence        = "needs_evidence"
	reviewRequired       = "review_required"
)

type Item struct {
	ID            string `json:"finding_id"`
	AssetID       string `json:"asset_id"`
	Code          string `json:"code"`
	State         string `json:"state"`
	ObservationID string `json:"observation_id"`
}

// A rule's declared criteria are also the criteria used by Evaluate.
// Binding these data and the policy constants in RuleDigest ties the result
// to the actual review profile.
type rule struct {
	Code             string   `json:"code"`
	State            string   `json:"state"`
	Classes          []string `json:"classes,omitempty"`
	OwnerUnconfirmed bool     `json:"owner_unconfirmed,omitempty"`
	VersionMissing   bool     `json:"version_missing,omitempty"`
	LifecycleUnknown bool     `json:"lifecycle_unknown,omitempty"`
}

var rules = []rule{
	{Code: "classification_unresolved", State: needsEvidence, Classes: []string{"unknown"}},
	{Code: "classification_conflict", State: reviewRequired, Classes: []string{"conflicting"}},
	{Code: "ownership_unresolved", State: needsEvidence, OwnerUnconfirmed: true},
	{Code: "version_unknown", State: needsEvidence, Classes: []string{"ai", "supporting"}, VersionMissing: true},
	{Code: "lifecycle_unknown", State: needsEvidence, LifecycleUnknown: true},
}

func (r rule) applies(asset assetgraph.Asset) bool {
	if len(r.Classes) != 0 && !slices.Contains(r.Classes, asset.Classification) {
		return false
	}
	if r.OwnerUnconfirmed && asset.OwnerRef != "" && asset.OwnerStatus == confirmedOwnerStatus {
		return false
	}
	if r.VersionMissing && asset.Version != "" {
		return false
	}
	if r.LifecycleUnknown && asset.Lifecycle != "" && asset.Lifecycle != unknownLifecycle {
		return false
	}
	return true
}

// RuleDigest binds the version, stable review identity convention, skip and
// owner confirmation semantics, and the actual executable rule table.
func RuleDigest() string {
	digest, _ := evidence.HashValue(struct {
		Version              string
		ConfirmedOwnerStatus string
		RetiredLifecycle     string
		UnknownLifecycle     string
		IdentityConvention   string
		Rules                []rule
	}{RuleVersion, confirmedOwnerStatus, retiredLifecycle, unknownLifecycle, "sha256:version-nul-asset-nul-code", rules})
	return digest
}

// Evaluate returns review work items in input asset and rule-table order. A
// later observation can clear or reproduce the same rule-specific identity
// without losing the observation reference that justified each result.
func Evaluate(assets []assetgraph.Asset) []Item {
	items := make([]Item, 0)
	for _, asset := range assets {
		if asset.Lifecycle == retiredLifecycle {
			continue
		}
		for _, r := range rules {
			if !r.applies(asset) {
				continue
			}
			items = append(items, Item{
				ID:      evidence.HashBytes([]byte(RuleVersion + "\x00" + asset.AssetID + "\x00" + r.Code)),
				AssetID: asset.AssetID, Code: r.Code, State: r.State, ObservationID: asset.ObservationID,
			})
		}
	}
	return items
}
