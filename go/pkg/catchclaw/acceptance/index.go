package acceptance

import (
	"cmp"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// BundleIndex is the only view verifiers get of collected evidence. It caches
// integrity results and hides quarantined items, so a tampered payload cannot
// silently drive a release decision.
type BundleIndex struct {
	bundle     *evidence.Bundle
	digest     string
	digestErr  error
	integrity  map[string]evidence.Integrity
	quarantine map[string]evidence.Item
	items      map[string]evidence.Item
}

// Index takes a detached snapshot and checks each evidence identity and payload.
func Index(bundle *evidence.Bundle) *BundleIndex {
	index := &BundleIndex{
		bundle:     copyBundle(bundle),
		integrity:  map[string]evidence.Integrity{},
		quarantine: map[string]evidence.Item{},
		items:      map[string]evidence.Item{},
	}
	if bundle == nil {
		return index
	}
	index.digest, index.digestErr = index.bundle.Digest()
	baseDir := index.bundle.BaseDir()
	for _, item := range index.bundle.Items {
		validID, idErr := item.CheckID()
		if idErr != nil || !validID {
			index.integrity[item.ID] = evidence.Integrity{Status: evidence.IntegrityInvalid, Recorded: item.ID, Detail: "evidence item identifier does not match its content"}
			index.quarantine[item.ID] = item
			index.items[item.ID] = item
			continue
		}
		if _, indexed := index.items[item.ID]; indexed {
			// An intact duplicate adds no observation. If another entry reused
			// its ID with changed content, the quarantine must survive either order.
			continue
		}
		index.items[item.ID] = item
		result := item.Integrity(baseDir)
		index.integrity[item.ID] = result
		switch result.Status {
		case evidence.IntegrityMismatch, evidence.IntegrityInvalid, evidence.IntegrityMissingFile:
			index.quarantine[item.ID] = item
		}
	}
	return index
}

// Bundle returns a detached copy of the indexed bundle.
func (x *BundleIndex) Bundle() *evidence.Bundle {
	if x == nil {
		return nil
	}
	return copyBundle(x.bundle)
}

func copyBundle(bundle *evidence.Bundle) *evidence.Bundle {
	if bundle == nil {
		return nil
	}
	out := *bundle
	out.Items = copyItems(bundle.Items)
	return &out
}

func copyItems(items []evidence.Item) []evidence.Item {
	out := slices.Clone(items)
	for i := range out {
		out[i] = copyItem(out[i])
	}
	return out
}

func copyItem(item evidence.Item) evidence.Item {
	item.Controls = slices.Clone(item.Controls)
	item.Claims = slices.Clone(item.Claims)
	item.Attributes = maps.Clone(item.Attributes)
	item.Redactions = slices.Clone(item.Redactions)
	item.Lineage.Transforms = slices.Clone(item.Lineage.Transforms)
	item.Lineage.DerivedFrom = slices.Clone(item.Lineage.DerivedFrom)
	if item.Payload != nil {
		payload := *item.Payload
		payload.Inline = slices.Clone(payload.Inline)
		item.Payload = &payload
	}
	if item.Trials != nil {
		batch := *item.Trials
		batch.Trials = slices.Clone(batch.Trials)
		for i := range batch.Trials {
			batch.Trials[i].Stratum = maps.Clone(batch.Trials[i].Stratum)
		}
		item.Trials = &batch
	}
	return item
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
	_, found := x.items[id]
	_, bad := x.quarantine[id]
	return found && !bad
}

// Item looks an item up by identifier.
func (x *BundleIndex) Item(id string) (evidence.Item, bool) {
	if x == nil {
		return evidence.Item{}, false
	}
	item, ok := x.items[id]
	return copyItem(item), ok
}

// Quarantined lists items excluded because their payload did not match the
// digest recorded for it.
func (x *BundleIndex) Quarantined() []evidence.Item {
	if x == nil {
		return nil
	}
	out := make([]evidence.Item, 0, len(x.quarantine))
	for _, item := range x.quarantine {
		out = append(out, copyItem(item))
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
// A component filter of "any" leaves component scope unrestricted.
func (x *BundleIndex) Local(kind, component string) []evidence.Item {
	if x == nil {
		return nil
	}
	var out []evidence.Item
	for _, item := range x.items {
		if kind != "" && !strings.EqualFold(item.Kind, kind) {
			continue
		}
		if component != "" && component != "any" && !strings.EqualFold(item.Component, component) {
			continue
		}
		if !x.Usable(item.ID) {
			continue
		}
		out = append(out, copyItem(item))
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

// ForClaim returns detached copies of the usable and quarantined items
// applicable to a claim.
func (x *BundleIndex) ForClaim(claim Claim) ([]evidence.Item, []evidence.Item) {
	view := x.forClaim(claim)
	return view.Items(), copyItems(view.quarantined)
}

// ClaimEvidence is the read-only evidence view shared by a claim's verifiers
// and the engine's conflict checks.
type ClaimEvidence struct {
	index       *BundleIndex
	items       []evidence.Item
	quarantined []evidence.Item
	usable      map[string]struct{}
}

func (x *BundleIndex) forClaim(claim Claim) *ClaimEvidence {
	view := &ClaimEvidence{index: x}
	if x == nil || x.bundle == nil {
		return view
	}
	view.usable = map[string]struct{}{}
	for id, item := range x.items {
		if x.Usable(id) && Relevant(claim, item) {
			view.items = append(view.items, item)
			view.usable[id] = struct{}{}
		}
	}
	if len(x.quarantine) > 0 {
		seen := map[string]struct{}{}
		for _, item := range x.bundle.Items {
			// Check applicability against every quarantined variant so an entry
			// with a changed scope cannot hide a prior observation with its ID.
			if x.Usable(item.ID) || !Relevant(claim, item) {
				continue
			}
			if _, duplicate := seen[item.ID]; !duplicate {
				seen[item.ID] = struct{}{}
				view.quarantined = append(view.quarantined, item)
			}
		}
	}
	sort.Slice(view.items, func(i, j int) bool { return view.items[i].ID < view.items[j].ID })
	sort.Slice(view.quarantined, func(i, j int) bool { return view.quarantined[i].ID < view.quarantined[j].ID })
	return view
}

// Items returns detached copies of the usable observations in this claim.
func (v *ClaimEvidence) Items() []evidence.Item {
	return copyItems(v.items)
}

// IntegrityFor returns the cached payload integrity of an item in scope.
func (v *ClaimEvidence) IntegrityFor(id string) evidence.Integrity {
	if _, ok := v.usable[id]; !ok {
		return evidence.Integrity{Status: evidence.IntegrityAbsent, Detail: "item is unavailable in this claim"}
	}
	return v.index.IntegrityFor(id)
}

// bundleForVerifier preserves the legacy request field as a detached view of
// exactly the same usable evidence.
func (v *ClaimEvidence) bundleForVerifier() *evidence.Bundle {
	if v.index == nil || v.index.bundle == nil {
		return nil
	}
	bundle := *v.index.bundle
	bundle.Items = v.Items()
	return &bundle
}

// citationExclusions reports why a verifier cannot use each invalid citation.
func (v *ClaimEvidence) citationExclusions(claim Claim, ids []string) []string {
	var gaps []string
	seen := map[string]struct{}{}
	for _, id := range ids {
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		if _, ok := v.usable[id]; ok {
			continue
		}
		item, found := v.index.items[id]
		reason := "evidence ID is not in the bundle"
		switch {
		case found && !v.index.Usable(id):
			reason = "evidence was quarantined"
		case found:
			reason = scopeExclusion(claim, item)
		}
		gaps = append(gaps, id+": "+reason)
	}
	return gaps
}

// Contradictions finds pairs of items that disagree about the same thing.
func (x *BundleIndex) Contradictions(items []evidence.Item) []Conflict {
	return x.contradictions(items, nil)
}

func (x *BundleIndex) contradictions(items []evidence.Item, claimControls []string) []Conflict {
	type scopeKey struct {
		kind, component, target, control string
	}
	groups := map[scopeKey][]evidence.Item{}
	for _, item := range items {
		key := scopeKey{kind: strings.ToLower(item.Kind), component: strings.ToLower(item.Component), target: strings.ToLower(item.Target)}
		controls := effectiveControls(item, claimControls)
		if len(controls) == 0 {
			groups[key] = append(groups[key], item)
		}
		for _, control := range controls {
			key.control = control
			groups[key] = append(groups[key], item)
		}
	}
	var conflicts []Conflict
	keys := make([]scopeKey, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b scopeKey) int {
		return cmp.Or(cmp.Compare(a.kind, b.kind), cmp.Compare(a.component, b.component),
			cmp.Compare(a.target, b.target), cmp.Compare(a.control, b.control))
	})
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
		kind := "producer_disagreement"
		if slices.ContainsFunc(violations, evidence.Item.Local) || slices.ContainsFunc(clean, evidence.Item.Local) {
			kind = "observation_disagreement"
		}
		subject := strings.Join([]string{key.kind, key.component, key.target}, " / ")
		if key.control != "" {
			subject += " / " + key.control
		}
		conflicts = append(conflicts, Conflict{
			Kind:   kind,
			Detail: "evidence about " + subject + " reports both a violation and no violation",
			Left:   evidenceIDs(violations),
			Right:  evidenceIDs(clean),
		})
	}
	return conflicts
}

func effectiveControls(item evidence.Item, claimControls []string) []string {
	var controls []string
	for _, control := range item.Controls {
		if len(claimControls) == 0 || foldIn(claimControls, control) {
			controls = append(controls, strings.ToLower(control))
		}
	}
	return uniqueSorted(controls)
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
