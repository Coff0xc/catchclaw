package usage

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

var errInventory = errors.New("usage requires the same authorized, owned deployment and revision in fresh independent inventory snapshots bracketing the window")

func visibleWindow(w catalog.Window, known time.Time) catalog.Window {
	if w.RevocationKnownAt.After(known) {
		w.RevokedAt, w.RevocationKnownAt = time.Time{}, time.Time{}
	}
	return w
}

// V1 intentionally accepts only a minimal catalog, not arbitrary graph data,
// connector payloads or descriptions. Reuse catalog's binding and freshness
// semantics at the two boundaries and at every intervening snapshot.
func (p *projection) inventory() error {
	in, grant, a := p.in, p.in.Permit, p.in.Assets
	if a.Mode != in.Mode || a.Scope != in.Scope || a.At != in.At || a.KnownAt != in.KnownAt ||
		len(a.Assets) != 1 || len(a.Sources) != 1 || len(a.Bindings) != 1 || len(a.Kinds) != 1 ||
		len(a.Batches) < 2 || len(a.Batches) > 16 || len(a.Rules) != 1 {
		return errInventory
	}
	asset, source, binding := a.Assets[0], a.Sources[0], a.Bindings[0]
	if !refs(grant.AuthorityRef, grant.EvidenceRef, grant.OwnerRef, grant.Revision, asset.Name, a.Kinds[0].Title.EN, a.Kinds[0].Title.ZH) ||
		!in.permits(grant.Window) || !in.permits(source.Window) || !in.permits(binding.Window) ||
		source.Role != "posture" || source.ID != grant.Endpoint.SourceID || source.Authority != grant.InventoryAuthority ||
		source.Connector != grant.InventoryConnector || strings.EqualFold(source.Authority, grant.AuthorityRef) ||
		asset.ID != grant.DeploymentID || asset.Kind != grant.DeploymentKind || asset.Owner != grant.OwnerRef || binding.Endpoint != grant.Endpoint ||
		binding.Evidence != grant.BindingEvidence || binding.AssetID != asset.ID || binding.RouteRef != "" || binding.Component != nil ||
		!p.reserve(grant.EvidenceRef, binding.Evidence) {
		return errInventory
	}
	// Controls are part of this profile. The uploaded inventory cannot
	// disable the check or substitute an easier asset policy.
	control := catalog.Rule{
		ID: "usage-revision", Revision: "v1", Kinds: []string{asset.Kind},
		Title: catalog.Text{EN: "Approved revision", ZH: "批准版本"}, Severity: "high",
		SourceID: source.ID, Field: "deployment_revision", Operator: "one_of", Values: []string{grant.Revision},
		Action: catalog.Text{EN: "Check the deployed revision.", ZH: "核实部署版本。"},
	}
	if !reflect.DeepEqual(a.Rules[0], control) {
		return errInventory
	}
	cuts := []time.Time{in.WindowStart, in.At}
	effective := map[time.Time]bool{}
	for _, b := range a.Batches {
		if len(b.Facts) != 1 || !stamp(b.At, b.KnownAt) || len(b.Facts[0].Attributes) != 2 ||
			!refs(b.Facts[0].Attributes["identity_verified"], b.Facts[0].Attributes["deployment_revision"]) {
			return errInventory
		}
		if b.KnownAt.After(in.KnownAt) || b.At.After(in.At) {
			continue
		}
		if effective[b.At] || !p.reserve(b.ID, b.Facts[0].Evidence) {
			return errInventory
		}
		effective[b.At] = true
		if b.At.After(in.WindowStart) {
			cuts = append(cuts, b.At)
		}
	}
	slices.SortFunc(cuts, time.Time.Compare)
	var last catalog.SourceStatus
	r := &p.report
	for _, cut := range slices.Compact(cuts) {
		a.At = cut
		raw, err := json.Marshal(a)
		if err != nil {
			return errInventory
		}
		c, err := catalog.Evaluate(raw)
		if err != nil || len(c.Bindings) != 1 || len(c.Assets) != 1 || len(c.Sources) != 1 || len(c.Gaps) != 0 ||
			c.Sources[0].State != "reported" || c.Sources[0].Covered != 1 || c.Assets[0].Decision != "expected" ||
			c.Assets[0].Attributes[source.ID+"/identity_verified"] != "yes" || c.Assets[0].Attributes[source.ID+"/deployment_revision"] != grant.Revision {
			return errInventory
		}
		current := c.Sources[0]
		if last.ID != "" && current.At.Sub(last.At) > time.Duration(source.MaxAgeSeconds)*time.Second {
			return errInventory
		}
		if last.BatchID != current.BatchID {
			r.InventorySnapshots = append(r.InventorySnapshots, current)
			r.InventoryEvidence = append(r.InventoryEvidence, current.BatchID)
			r.InventoryEvidence = append(r.InventoryEvidence, c.Assets[0].Evidence...)
		}
		last = current
		r.DeploymentKey, r.Binding = c.Assets[0].Key, c.Bindings[0]
	}
	if last.At.Before(in.WindowEnd) || len(r.InventorySnapshots) < 2 || !r.Binding.Covers(in.WindowStart, in.KnownAt) {
		return errInventory
	}
	source.Window = visibleWindow(source.Window, in.KnownAt)
	grant.Window = visibleWindow(grant.Window, in.KnownAt)
	r.InventorySource, r.Permit = source, grant
	r.InventoryEvidence = unique(r.InventoryEvidence)
	r.DeploymentKind = asset.Kind
	r.DeploymentID, r.Revision, r.OwnerRef = asset.ID, grant.Revision, asset.Owner
	return nil
}
