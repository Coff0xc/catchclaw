package workbench

import (
	"cmp"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func catalogModule() module {
	return module{sample: catalog.Sample, alternate: sampleUsageInventory, evaluate: func(raw []byte, _ snapshot) (analysis, error) {
		r, err := catalog.Evaluate(raw)
		if err != nil {
			return analysis{}, err
		}
		ref, err := evidence.HashJSON(raw)
		if err != nil {
			return analysis{}, err
		}
		return analysis{scope: boundary{r.TenantID, r.Region, r.Environment}, at: r.At, knownAt: r.KnownAt, report: r, inventoryRef: ref}, nil
	}}
}

type assetLink struct {
	AssetID  string `json:"asset_id"`
	CaseID   string `json:"case_id"`
	Evidence string `json:"evidence"`
}

// Reconstruct the existing identity key, including its binding, route or
// exact publisher, product, origin, slot and advisory. A matching display
// label alone is never enough to create a join.
func (w snapshot) linkAssets() []assetLink {
	r, ok := w.analyses["catalog"].report.(catalog.Report)
	if !ok || len(w.byID) == 0 {
		return nil
	}
	connectors := map[string]string{}
	for _, source := range r.Sources {
		if source.State == "reported" {
			connectors[source.ID] = source.Connector
		}
	}
	links := map[string]assetLink{}
	conflicts := map[string]bool{}
	for _, b := range r.Bindings {
		connector := connectors[b.SourceID]
		if connector == "" {
			continue
		}
		k := caseKey{Scope: scoped(r.TenantID, r.Region, ingest.Scope{Environment: r.Environment, Connector: connector}), Subject: b.ExternalRef, Binding: b.BindingID}
		switch {
		case b.RouteRef != "":
			k.Kind, k.Route = "ingress", b.RouteRef
		case b.Component != nil:
			k.Kind, k.Slot, k.Context, k.Origin = "supply", b.DependencyID, b.AdvisoryID, *b.Component
		default:
			continue
		}
		id, err := k.id()
		c := w.byID[id]
		if err != nil || !caseVisibleAt(c, r.At, r.KnownAt) || !b.Covers(c.At, r.KnownAt) {
			continue
		}
		if prior, exists := links[id]; exists && prior.AssetID != b.AssetID {
			conflicts[id] = true
		}
		links[id] = assetLink{AssetID: b.AssetID, CaseID: id, Evidence: b.Evidence}
	}
	var joined []assetLink
	for id, l := range links {
		if !conflicts[id] {
			joined = append(joined, l)
		}
	}
	slices.SortFunc(joined, func(a, b assetLink) int {
		return cmp.Or(cmp.Compare(a.AssetID, b.AssetID), cmp.Compare(a.CaseID, b.CaseID))
	})
	return joined
}

// The linked decision reflects the entire case history. An earlier effective
// event can be learned after a later one, even inside a compound verification.
func caseVisibleAt(c *Case, at, known time.Time) bool {
	if c == nil || len(c.Events) == 0 || c.At.After(at) {
		return false
	}
	for _, e := range c.Events {
		if !eventVisibleAt(e, at, known) {
			return false
		}
	}
	return true
}

// Keep a compound verification whole. Neither its headline nor any of its
// embedded signals may fall outside either report cutoff.
func eventVisibleAt(e Event, at, known time.Time) bool {
	if e.At.After(at) || e.KnownAt.After(known) || e.signal.At.After(at) || e.signal.KnownAt.After(known) {
		return false
	}
	for _, prior := range e.prior {
		if prior.At.After(at) || prior.KnownAt.After(known) {
			return false
		}
	}
	return true
}
