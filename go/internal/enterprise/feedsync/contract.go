package feedsync

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const inventoryAge = 24 * time.Hour

type source struct {
	role     string
	grant    Grant
	bindings map[ingest.IngressBinding]bool
}

type receiver struct {
	contract       Contract
	at, known      time.Time
	period         time.Duration
	last           int
	inventory      ingest.Batch
	assets         map[string]ingest.IngressAsset
	inventoryOwner string
	sources        []source
}

func decode(raw []byte, dst any) error {
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) || ingest.DecodeDocument(raw, dst) != nil {
		return errors.New("expected one bounded ingress sync document")
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(dst)
	if err != nil || typedErr != nil || wire != typed {
		return errors.New("expected exact ingress sync fields")
	}
	return nil
}

func (c Contract) scope() catalog.Scope {
	return catalog.Scope{TenantID: c.Policy.TenantID, Region: c.Policy.Region, Environment: c.Inventory.Scope.Environment}
}

func (c Contract) normalize(x Export, known time.Time) (ingest.Batch, error) {
	route, err := c.Policy.Authorize(x.SourceID, c.Policy.Region)
	if err != nil {
		return ingest.Batch{}, err
	}
	if x.Mode != "full" || x.Scope != c.Inventory.Scope || x.EndedAt.After(known) ||
		!ingest.EvidenceReference(x.BatchID) || !ingest.EvidenceReference(x.Revision) || x.Records == nil {
		return ingest.Batch{}, errors.New("expected a full ingress snapshot in the receiver scope")
	}
	raw, err := json.Marshal(x)
	if err != nil {
		return ingest.Batch{}, err
	}
	batch, err := ingest.Normalize(route, raw, known)
	if err != nil {
		return ingest.Batch{}, err
	}
	if len(batch.Observations) != len(x.Records) {
		return ingest.Batch{}, errors.New("duplicate event in ingress export")
	}
	return batch, nil
}

// Native records are opaque to the envelope decoder. Forbid case aliases
// inside a record as well, before invoking the shared adapter.
func exactRecords(x Export) bool {
	type meta struct {
		EventID    string    `json:"event_id"`
		ObservedAt time.Time `json:"observed_at"`
	}
	for _, raw := range x.Records {
		var record any
		switch x.Schema {
		case ingest.IngressAssetsSchema:
			record = &struct {
				meta
				ingest.IngressAsset
			}{}
		case ingest.IngressGatewaySchema:
			record = &struct {
				meta
				ingest.IngressGateway
			}{}
		case ingest.IngressObserverSchema:
			record = &struct {
				meta
				ingest.IngressObserver
			}{}
		default:
			return false
		}
		if decode(raw, record) != nil {
			return false
		}
	}
	return true
}

func newReceiver(c Contract, at, known time.Time) (receiver, error) {
	r := receiver{contract: c, at: at.UTC(), known: known.UTC(), assets: make(map[string]ingest.IngressAsset)}
	if c.Schema != ContractSchema || c.Mode != synthetic || len(c.Grants) != 2 ||
		c.FirstStart.IsZero() || c.FirstEnd.Before(c.FirstStart) ||
		c.PeriodSeconds < 1 || c.PeriodSeconds > 86400 || c.MaxAgeSeconds < 1 || c.MaxAgeSeconds > 86400 ||
		at.Before(c.FirstEnd) || known.Before(at) || c.InventoryKnownAt.Before(c.Inventory.EndedAt) ||
		c.InventoryKnownAt.After(known) || c.Inventory.EndedAt.After(c.FirstStart) ||
		c.Inventory.StartedAt.Before(at.Add(-inventoryAge)) {
		return receiver{}, errors.New("invalid synthetic contract, inventory age or assessment clocks")
	}
	r.period = time.Duration(c.PeriodSeconds) * time.Second
	if c.FirstEnd.Sub(c.FirstStart) >= r.period || at.Sub(c.FirstEnd) >= maxWindows*r.period {
		return receiver{}, errors.New("overlapping or excessive source windows")
	}
	r.last = int(at.Sub(c.FirstEnd) / r.period)
	p, err := json.Marshal(c.Policy)
	if err != nil {
		return receiver{}, err
	}
	if _, err := ingest.ParsePolicy(p); err != nil {
		return receiver{}, err
	}
	bySchema := map[string]ingest.Source{}
	authorities := map[string]bool{}
	for _, s := range c.Policy.Sources {
		if !slices.Contains([]string{ingest.IngressAssetsSchema, ingest.IngressGatewaySchema, ingest.IngressObserverSchema}, s.Schema) ||
			s.Scope != c.Inventory.Scope {
			continue
		}
		auth := strings.ToLower(s.AuthorityRef)
		if !ingest.EvidenceReference(s.ID) || auth == "" || authorities[auth] || bySchema[s.Schema].ID != "" {
			return receiver{}, errors.New("independent inventory, gateway and observation registrations required")
		}
		authorities[auth] = true
		bySchema[s.Schema] = s
	}
	inv := bySchema[ingest.IngressAssetsSchema]
	if inv.ID == "" || inv.ID != c.Inventory.SourceID || c.Inventory.Page != (ingest.Page{Number: 1, Total: 1}) ||
		len(c.Inventory.Records) < 1 || len(c.Inventory.Records) > maxBindings || !exactRecords(c.Inventory) {
		return receiver{}, errors.New("one complete receiver-owned ingress inventory required")
	}
	r.inventoryOwner = inv.AuthorityRef
	r.inventory, err = c.normalize(c.Inventory, c.InventoryKnownAt)
	if err != nil {
		return receiver{}, err
	}
	for _, obs := range r.inventory.Observations {
		var asset ingest.IngressAsset
		if ingest.DecodeDocument(obs.Facts, &asset) != nil || r.assets[asset.EndpointID].EndpointID != "" ||
			strings.EqualFold(asset.OwnerRef, bySchema[ingest.IngressObserverSchema].AuthorityRef) {
			return receiver{}, errors.New("unique registered ingress bindings and independent owners required")
		}
		r.assets[asset.EndpointID] = asset
	}
	if strings.EqualFold(c.Grants[0].GrantRef, c.Grants[1].GrantRef) {
		return receiver{}, errors.New("independent grant references required")
	}
	for _, spec := range []struct{ role, schema string }{{gateway, ingest.IngressGatewaySchema}, {external, ingest.IngressObserverSchema}} {
		s, err := r.source(spec.role, bySchema[spec.schema])
		if err != nil {
			return receiver{}, err
		}
		r.sources = append(r.sources, s)
	}
	return r, nil
}

func (r receiver) source(role string, entry ingest.Source) (source, error) {
	i := slices.IndexFunc(r.contract.Grants, func(g Grant) bool { return g.SourceID == entry.ID })
	if entry.ID == "" || i < 0 {
		return source{}, errors.New("missing registered ingress source or grant")
	}
	g := r.contract.Grants[i]
	w := g.Window
	if entry.AuthorityRef != g.AuthorityRef || !ingest.EvidenceReference(g.GrantRef) || len(g.Bindings) > maxBindings ||
		w.ValidFrom.IsZero() || w.KnownAt.IsZero() || !w.ValidUntil.After(w.ValidFrom) ||
		w.RevokedAt.IsZero() != w.RevocationKnownAt.IsZero() ||
		!w.RevokedAt.IsZero() && (w.RevokedAt.Before(w.ValidFrom) || w.RevocationKnownAt.Before(w.KnownAt) || w.RevocationKnownAt.Before(w.RevokedAt)) {
		return source{}, errors.New("invalid receiver-owned ingress grant")
	}
	s := source{role: role, grant: g, bindings: map[ingest.IngressBinding]bool{}}
	seen := map[string]bool{}
	for _, b := range g.Bindings {
		a, registered := r.assets[b.EndpointID]
		if !b.Valid() || seen[b.EndpointID] || registered && b != a.IngressBinding || !registered && role != external {
			return source{}, errors.New("grant must name unique exact ingress bindings")
		}
		seen[b.EndpointID] = true
		s.bindings[b] = true
	}
	for _, a := range r.assets {
		if !s.bindings[a.IngressBinding] {
			return source{}, errors.New("missing registered ingress binding in grant")
		}
	}
	return s, nil
}

func (r receiver) bounds(slot int) (time.Time, time.Time) {
	d := time.Duration(slot) * r.period
	return r.contract.FirstStart.Add(d), r.contract.FirstEnd.Add(d)
}
