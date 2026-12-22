package acceptance

import (
	"sort"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// BundleIndex is the only view verifiers get of collected evidence. It caches
// integrity results and hides quarantined items, so a tampered payload cannot
// silently drive a release decision.
type BundleIndex struct {
	bundle     *evidence.Bundle
	integrity  map[string]evidence.Integrity
	quarantine map[string]evidence.Item
	items      map[string]evidence.Item
}

// Index builds an integrity-checked view over a bundle.
func Index(bundle *evidence.Bundle) *BundleIndex {
	index := &BundleIndex{
		bundle:     bundle,
		integrity:  map[string]evidence.Integrity{},
		quarantine: map[string]evidence.Item{},
		items:      map[string]evidence.Item{},
	}
	if bundle == nil {
		return index
	}
	baseDir := bundle.BaseDir()
	for _, item := range bundle.Items {
		index.items[item.ID] = item
		validID, idErr := item.CheckID()
		if idErr != nil || !validID {
			index.integrity[item.ID] = evidence.Integrity{Status: evidence.IntegrityInvalid, Recorded: item.ID, Detail: "evidence item identifier does not match its content"}
			index.quarantine[item.ID] = item
			continue
		}
		result := item.Integrity(baseDir)
		index.integrity[item.ID] = result
		switch result.Status {
		case evidence.IntegrityMismatch, evidence.IntegrityInvalid, evidence.IntegrityMissingFile:
			index.quarantine[item.ID] = item
		}
	}
	return index
}

// Bundle returns the underlying bundle.
func (x *BundleIndex) Bundle() *evidence.Bundle {
	if x == nil {
		return nil
	}
	return x.bundle
}

// IntegrityFor reports the cached integrity result for an item.
func (x *BundleIndex) IntegrityFor(id string) evidence.Integrity {
	if x == nil {
		return evidence.Integrity{Status: evidence.IntegrityAbsent, Detail: "no bundle"}
	}
	if result, ok := x.integrity[id]; ok {
		return result
	}
	return evidence.Integrity{Status: evidence.IntegrityAbsent, Detail: "unknown evidence id " + id}
}

// AllVerified reports whether every listed item has a recomputable payload that
// matches its recorded digest.
func (x *BundleIndex) AllVerified(ids []string) bool {
	if len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if !x.IntegrityFor(id).Verified() {
			return false
		}
	}
	return true
}

// Usable reports whether an item may be cited by a verdict.
func (x *BundleIndex) Usable(id string) bool {
	if x == nil {
		return false
	}
	_, bad := x.quarantine[id]
	return !bad
}

// Item looks an item up by identifier.
func (x *BundleIndex) Item(id string) (evidence.Item, bool) {
	if x == nil {
		return evidence.Item{}, false
	}
	item, ok := x.items[id]
	return item, ok
}

// Quarantined lists items excluded because their payload did not match the
// digest recorded for it.
func (x *BundleIndex) Quarantined() []evidence.Item {
	if x == nil {
		return nil
	}
	out := make([]evidence.Item, 0, len(x.quarantine))
	for _, item := range x.quarantine {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Counts tallies integrity outcomes for a set of identifiers.
func (x *BundleIndex) Counts(ids []string) IntegrityCounts {
	var counts IntegrityCounts
	for _, id := range ids {
		switch x.IntegrityFor(id).Status {
		case evidence.IntegrityVerified:
			counts.Verified++
		case evidence.IntegrityMismatch:
			counts.Mismatch++
		case evidence.IntegrityAbsent:
			counts.Absent++
		default:
			counts.Unverifiable++
		}
	}
	return counts
}

// Local returns usable items of a kind, optionally narrowed to a component.
// A component filter of "any" matches items that carry no component reference,
// which is how subject-wide evidence (a signed report) is attached.
func (x *BundleIndex) Local(kind, component string) []evidence.Item {
	if x == nil || x.bundle == nil {
		return nil
	}
	var out []evidence.Item
	for _, item := range x.bundle.Items {
		if kind != "" && !strings.EqualFold(item.Kind, kind) {
			continue
		}
		if component != "" && component != "any" && !strings.EqualFold(item.Component, component) {
			continue
		}
		if !x.Usable(item.ID) {
			continue
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// LocalOnly restricts Local to evidence produced by the operator, which is the
// precondition for a verified conclusion.
func (x *BundleIndex) LocalOnly(kind, component string) []evidence.Item {
	all := x.Local(kind, component)
	out := make([]evidence.Item, 0, len(all))
	for _, item := range all {
		if item.Local() {
			out = append(out, item)
		}
	}
	return out
}

// ForClaim returns usable items that can speak to a claim, plus the items that
// were quarantined while trying.
func (x *BundleIndex) ForClaim(claim Claim) ([]evidence.Item, []evidence.Item) {
	if x == nil || x.bundle == nil {
		return nil, nil
	}
	var matched, quarantined []evidence.Item
	for _, item := range x.bundle.Items {
		if !x.relevant(claim, item) {
			continue
		}
		if !x.Usable(item.ID) {
			quarantined = append(quarantined, item)
			continue
		}
		matched = append(matched, item)
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].ID < matched[j].ID })
	return matched, quarantined
}

func (x *BundleIndex) relevant(claim Claim, item evidence.Item) bool {
	if len(claim.Components) > 0 && item.Component != "" {
		matched := false
		for _, component := range claim.Components {
			if strings.EqualFold(item.Component, component) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(claim.Controls) > 0 {
		for _, control := range claim.Controls {
			for _, recorded := range item.Controls {
				if strings.EqualFold(control, recorded) {
					return true
				}
			}
		}
		return false
	}
	if len(claim.Verifiers) > 0 {
		// An item that explicitly targets claim ids is only relevant to them.
		if len(item.Claims) > 0 {
			for _, hint := range item.Claims {
				if strings.EqualFold(hint, claim.ID) {
					return true
				}
			}
			if item.Component == "" && len(claim.Components) == 0 {
				return false
			}
			return false
		}
	}
	return true
}

// Contradictions finds pairs of items that disagree about the same thing.
func (x *BundleIndex) Contradictions(items []evidence.Item) []Conflict {
	groups := map[string][]evidence.Item{}
	for _, item := range items {
		key := strings.ToLower(item.Kind) + "|" + strings.ToLower(item.Component) + "|" + strings.ToLower(item.Target)
		groups[key] = append(groups[key], item)
	}
	var conflicts []Conflict
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		group := groups[key]
		var violations, clean []evidence.Item
		for _, item := range group {
			switch item.Outcome {
			case evidence.OutcomeViolation:
				violations = append(violations, item)
			case evidence.OutcomeNoViolation:
				clean = append(clean, item)
			}
		}
		if len(violations) == 0 || len(clean) == 0 {
			continue
		}
		local := false
		combined := append(append([]evidence.Item{}, violations...), clean...)
		for _, item := range combined {
			if item.Local() {
				local = true
			}
		}
		kind := "producer_disagreement"
		if local {
			kind = "observation_disagreement"
		}
		conflicts = append(conflicts, Conflict{
			Kind:   kind,
			Detail: "evidence about " + strings.ReplaceAll(key, "|", " / ") + " reports both a violation and no violation",
			Left:   evidenceIDs(violations),
			Right:  evidenceIDs(clean),
		})
	}
	return conflicts
}

func evidenceIDs(items []evidence.Item) string {
	ids := make([]string, 0, len(items))
	for _, item := range items {
		ids = append(ids, item.ID)
	}
	return strings.Join(ids, ",")
}

// Claim is extended here with the control identifiers a receipt must cover.
func claimControls(claim Claim) []string {
	out := make([]string, 0, len(claim.Controls)+1)
	if claim.Control != "" {
		out = append(out, claim.Control)
	}
	out = append(out, claim.Controls...)
	return uniqueSorted(out)
}
