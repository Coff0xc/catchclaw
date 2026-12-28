package detectionquality

import "github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"

// SupportClaim records a conservative sample-size screen on the synthetic
// evidence. Source-scoped asset groups are an upper bound on independent
// samples; a separate review must establish partition and source independence.
type SupportClaim struct {
	MinimumPositivesPerClass   int            `json:"minimum_positives_per_class"`
	MinimumNegativesPerClass   int            `json:"minimum_negatives_per_class"`
	SampleSizeMet              bool           `json:"sample_size_met"`
	PublicClaimEligible        bool           `json:"public_claim_eligible"`
	GroupBasis                 string         `json:"group_basis"`
	Groups                     []GroupSupport `json:"groups"`
	IndependentHoldoutVerified bool           `json:"independent_holdout_verified"`
}

// GroupSupport counts each observed asset at most once per classification or
// rule. Mixed and unresolved groups contribute to neither support denominator.
type GroupSupport struct {
	Label            string `json:"label"`
	PositiveGroups   int    `json:"positive_groups"`
	NegativeGroups   int    `json:"negative_groups"`
	MixedGroups      int    `json:"mixed_groups"`
	UnresolvedGroups int    `json:"unresolved_groups"`
}

type sampleState uint8

const (
	samplePositive sampleState = 1 << iota
	sampleNegative
	sampleUnresolved
)

type supportGroups struct {
	labels []string
	assets []map[string]sampleState
}

func newSupportGroups(labels []string) supportGroups {
	groups := supportGroups{labels: labels, assets: make([]map[string]sampleState, len(labels))}
	for i := range groups.assets {
		groups.assets[i] = make(map[string]sampleState)
	}
	return groups
}

func (g supportGroups) add(label int, assetID, observationID string, state sampleState) {
	if !evidence.IsHash(assetID) || !evidence.IsHash(observationID) {
		return
	}
	g.assets[label][assetID] |= state
}

func (g supportGroups) claim() SupportClaim {
	claim := SupportClaim{
		MinimumPositivesPerClass: 100, MinimumNegativesPerClass: 100,
		SampleSizeMet: true, GroupBasis: "source_scoped_asset_id",
		Groups: make([]GroupSupport, len(g.labels)),
	}
	for i, label := range g.labels {
		counts := GroupSupport{Label: label}
		for _, state := range g.assets[i] {
			switch state {
			case samplePositive:
				counts.PositiveGroups++
			case sampleNegative:
				counts.NegativeGroups++
			case samplePositive | sampleNegative:
				counts.MixedGroups++
			default:
				counts.UnresolvedGroups++
			}
		}
		if counts.PositiveGroups < claim.MinimumPositivesPerClass || counts.NegativeGroups < claim.MinimumNegativesPerClass {
			claim.SampleSizeMet = false
		}
		claim.Groups[i] = counts
	}
	return claim
}

func classificationSupport(assets []AssetResult) SupportClaim {
	groups := newSupportGroups(classes)
	for _, asset := range assets {
		if asset.Expected == "" {
			continue
		}
		for i, class := range classes {
			state := sampleUnresolved
			if asset.Expected == class {
				state = samplePositive
			} else if isClass(asset.Expected) {
				state = sampleNegative
			}
			groups.add(i, asset.AssetID, asset.ObservationID, state)
		}
	}
	return groups.claim()
}
