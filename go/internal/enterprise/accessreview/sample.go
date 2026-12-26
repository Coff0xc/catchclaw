package accessreview

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
)

// Sample returns the native catalog exercise with a configured entrance.
func Sample() []byte {
	raw, err := Scenario("default")
	if err != nil {
		panic(err) // broken embedded fixture
	}
	return raw
}

// Scenario varies source evidence or a query. Each before/after pair uses
// identical facts and changes only the time knowledge became available.
func Scenario(name string) ([]byte, error) {
	in := Input{Schema: InputSchema, Mode: "synthetic"}
	if name == "crm" {
		in.Kind, in.Source = "crm", crmreview.Sample()
		return json.Marshal(in)
	}
	var source catalog.Input
	if err := json.Unmarshal(catalog.Sample(), &source); err != nil {
		return nil, err
	}
	design := slices.IndexFunc(source.Batches, func(b catalog.Batch) bool { return b.SourceID == "design" })
	if design < 0 {
		return nil, errors.New("missing design exercise")
	}
	b := &source.Batches[design]
	q := catalog.TraceQuery{RootID: "support-mcp"}
	late := source.KnownAt.Add(4 * time.Minute)
	switch name {
	case "", "default":
	case "reverse":
		q.RootID, q.Direction = "mcp-live", "reverse"
	case "bounded":
		q.MaxDepth = 1
	case "cycle":
		for _, l := range b.Links {
			if l.Evidence == "design-agent-support-agent-ops" {
				l.From, l.To, l.Evidence = l.To, l.From, "design-agent-ops-agent-support"
				b.Links = append(b.Links, l)
				break
			}
		}
	case "missing-source":
		b.Complete = false
	case "before-revocation", "revoked":
		if name == "before-revocation" {
			q.At, q.KnownAt = source.At, source.KnownAt
		}
		source.KnownAt = late
		for i, binding := range source.Bindings {
			if binding.SourceID == "registry" && binding.AssetID == "ticket-update" {
				source.Bindings[i].RevokedAt = source.At.Add(-6 * time.Minute)
				source.Bindings[i].RevocationKnownAt = late
			}
		}
	case "before-correction", "corrected":
		if name == "before-correction" {
			q.At, q.KnownAt = source.At, source.KnownAt
		}
		source.KnownAt = late
		fix := *b
		fix.ID, fix.KnownAt = "demo-design-correction", late
		fix.Links = slices.DeleteFunc(slices.Clone(b.Links), func(l catalog.Link) bool {
			return l.Evidence == "design-support-principal-credential-slot"
		})
		source.Batches = append(source.Batches, fix)
	default:
		return nil, errors.New("unknown synthetic access review scenario")
	}
	raw, err := json.Marshal(source)
	if err != nil {
		return nil, err
	}
	in.Kind, in.Source, in.Query = "catalog", raw, &q
	return json.Marshal(in)
}
