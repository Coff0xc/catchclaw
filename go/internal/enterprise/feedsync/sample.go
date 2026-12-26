package feedsync

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// The native perimeter examples plus dispatch's candidate-mcp observation.
// No registration or proposed owner for that candidate is included.
//
//go:embed testdata/ingress.json
var fixture []byte

type examples struct {
	Policy    ingest.Policy `json:"policy"`
	Inventory Export        `json:"inventory"`
	Gateway   Export        `json:"gateway"`
	External  Export        `json:"external"`
}

func Sample() []byte {
	raw, err := Scenario("default")
	if err != nil {
		panic(err)
	}
	return raw
}

// Scenario returns editable source materials. No result is a fixture.
func Scenario(name string) ([]byte, error) {
	return ScenarioPart(name, "input")
}

// ScenarioPart keeps the receiver's contract and the sender's delivery on
// different paths. Resume and corrected deliveries contain only the new pages.
func ScenarioPart(name, part string) ([]byte, error) {
	in, err := scenario(name)
	if err != nil {
		return nil, err
	}
	switch part {
	case "input":
		return json.MarshalIndent(in, "", "  ")
	case "contract":
		return json.MarshalIndent(in.Contract, "", "  ")
	case "delivery":
		delivery := Delivery{Schema: DeliverySchema, Mode: synthetic, Pages: []Page{}}
		items := in.Pages
		switch name {
		case "resume":
			items = items[len(items)-1:]
		case "corrected":
			items = items[4:]
		case "before-correction":
			items = items[:4]
		case "revoked":
			items = nil
		}
		for _, receipt := range items {
			delivery.Pages = append(delivery.Pages, receipt.Page)
		}
		return json.MarshalIndent(delivery, "", "  ")
	default:
		return nil, errors.New("expected input, contract or delivery")
	}
}

func scenario(name string) (Input, error) {
	var f examples
	if err := decode(fixture, &f); err != nil {
		return Input{}, err
	}
	t := f.Inventory.EndedAt
	c := Contract{Schema: ContractSchema, Mode: synthetic, Policy: f.Policy, Inventory: f.Inventory,
		InventoryKnownAt: t, FirstStart: t, FirstEnd: t, PeriodSeconds: 300, MaxAgeSeconds: 86400}
	for _, src := range f.Policy.Sources {
		if src.ID != gateway && src.ID != external {
			continue
		}
		g := Grant{SourceID: src.ID, AuthorityRef: src.AuthorityRef, GrantRef: "grant-" + src.ID,
			Window: catalog.Window{ValidFrom: t.Add(-15 * time.Minute), ValidUntil: t.Add(23 * time.Hour), KnownAt: t.Add(-16 * time.Minute)}}
		records := slices.Clone(f.Inventory.Records)
		if src.ID == external {
			records = append(records, f.External.Records[len(f.External.Records)-1])
		}
		for _, record := range records {
			var b ingest.IngressBinding
			if err := json.Unmarshal(record, &b); err != nil {
				return Input{}, err
			}
			g.Bindings = append(g.Bindings, b)
		}
		c.Grants = append(c.Grants, g)
	}
	in := Input{Schema: InputSchema, Mode: synthetic, Scope: c.scope(), Connector: c.Inventory.Scope.Connector,
		At: t.Add(time.Minute), KnownAt: t.Add(2 * time.Minute), Contract: c, Pages: []Receipt{}}
	if err := in.addWindow(f, 0, false); err != nil {
		return Input{}, err
	}
	switch name {
	case "default":
	case "status":
		in.Pages = []Receipt{}
	case "duplicate":
		in.Pages = append(in.Pages, in.Pages[2])
	case "reordered":
		slices.Reverse(in.Pages)
	case "missing-page":
		in.Pages = slices.Delete(in.Pages, 2, 3)
	case "reused-provenance":
		in.Pages[2].Page.ProvenanceRef = in.Pages[0].Page.ProvenanceRef
	case "revoked":
		in.KnownAt = t.Add(3 * time.Minute)
		in.Contract.Grants[1].Window.RevokedAt = t.Add(30 * time.Second)
		in.Contract.Grants[1].Window.RevocationKnownAt = in.KnownAt
	case "before-correction", "corrected":
		if err := in.addWindow(f, 0, true); err != nil {
			return Input{}, err
		}
		if name == "corrected" {
			in.KnownAt = t.Add(3 * time.Minute)
		}
	case "stale":
		in.At, in.KnownAt = t.Add(6*time.Minute), t.Add(7*time.Minute)
	case "missing-window":
		if err := in.addWindow(f, 2, false); err != nil {
			return Input{}, err
		}
		in.At, in.KnownAt = t.Add(11*time.Minute), t.Add(12*time.Minute)
	case "complete", "interrupted", "resume", "cursor-conflict":
		if err := in.addWindow(f, 1, false); err != nil {
			return Input{}, err
		}
		in.At, in.KnownAt = t.Add(6*time.Minute), t.Add(7*time.Minute)
		switch name {
		case "cursor-conflict":
			in.Pages[6].Page.PreviousCursor = "gateway-c1"
			in.Pages[7].Page.PreviousCursor = "gateway-c1"
		case "interrupted", "resume":
			in.Pages[6], in.Pages[7] = in.Pages[7], in.Pages[6]
			if name == "interrupted" {
				in.Pages = in.Pages[:7]
			}
		}
	default:
		return Input{}, errors.New("unknown ingress sync scenario")
	}
	return in, nil
}

func (in *Input) addWindow(f examples, slot int, correction bool) error {
	offset := time.Duration(slot) * 5 * time.Minute
	for i, x := range []Export{f.Gateway, f.External} {
		if correction && x.SourceID != external {
			continue
		}
		g := in.Contract.Grants[i]
		p := Page{GrantRef: g.GrantRef, AuthorityRef: g.AuthorityRef}
		x.Cursor = fmt.Sprintf("%s-c%d", x.SourceID, slot+1)
		x.StartedAt, x.EndedAt = x.StartedAt.Add(offset), x.EndedAt.Add(offset)
		known := x.EndedAt.Add(2 * time.Minute)
		if slot > 0 {
			p.PreviousCursor = fmt.Sprintf("%s-c%d", x.SourceID, slot)
			x.BatchID = fmt.Sprintf("window-%d-%s", slot+1, x.SourceID)
			x.Revision = fmt.Sprintf("revision-%d", slot+1)
		}
		if correction {
			known = known.Add(time.Minute)
			p.Supersedes = x.BatchID
			x.BatchID, x.Revision = "correction-external", "corrected"
		}
		records := slices.Clone(x.Records)
		if slot > 0 || correction {
			for j, raw := range records {
				var row map[string]string
				if err := json.Unmarshal(raw, &row); err != nil {
					return err
				}
				row["observed_at"] = x.EndedAt.Format(time.RFC3339)
				if slot > 0 {
					row["event_id"] = fmt.Sprintf("w%d-%s", slot+1, row["event_id"])
				}
				if correction && row["endpoint_id"] == "agent-admin" {
					row["visibility"], row["authentication"] = "private", "unknown"
				}
				changed, err := json.Marshal(row)
				if err != nil {
					return err
				}
				records[j] = changed
			}
		}
		for j, part := range [][]json.RawMessage{records[:2], records[2:]} {
			x.Page = ingest.Page{Number: j + 1, Total: 2}
			x.Records = part
			p.ProvenanceRef = fmt.Sprintf("receipt-%s-%d", x.BatchID, j+1)
			p.Export = x
			in.Pages = append(in.Pages, Receipt{KnownAt: known, Page: p})
		}
	}
	return nil
}
