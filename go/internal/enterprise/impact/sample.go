package impact

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
)

//go:embed sample.json
var mappingSample string

//go:embed assets.json
var inventorySample string

//go:embed delegation.json
var delegationSample string

// Sample returns an independent copy of the mapping template only.
func Sample() []byte { return []byte(mappingSample) }

// Scenario returns a mapping only. Use Samples for the separate source
// exports, especially when changing either source or the knowledge cutoff.
func Scenario(name string) ([]byte, error) {
	mapping, _, _, err := Samples(name)
	return mapping, err
}

// Samples returns mapping, catalog input and delegation input, in that order.
// The dedicated exercise leaves all unrelated product examples untouched.
func Samples(name string) ([]byte, []byte, []byte, error) {
	if name == "default" {
		return Sample(), []byte(inventorySample), []byte(delegationSample), nil
	}
	var in Input
	var a catalog.Input
	var d delegation.Document
	if json.Unmarshal(Sample(), &in) != nil || json.Unmarshal([]byte(inventorySample), &a) != nil || json.Unmarshal([]byte(delegationSample), &d) != nil {
		return nil, nil, nil, fmt.Errorf("invalid embedded impact exercise")
	}
	earlier := in.At.Add(10 * time.Minute)
	correction := in.At.Add(15 * time.Minute)
	switch name {
	case "missing":
		in.Mappings = []Change{}
	case "unbound":
		for _, c := range in.Mappings {
			in.Mappings = append(in.Mappings, Change{ID: c.ID, Revision: c.Revision + 1, Action: "unbind", KnownAt: correction, EvidenceRef: "withdraw-" + c.ID})
		}
	case "before-correction", "corrected":
		fixed := in.Mappings[0]
		fixed.Revision++
		fixed.EvidenceRef = "corrected-mapping"
		fixed.KnownAt = correction
		original := *fixed.Claim
		original.CallID = "incorrect-call"
		in.Mappings[0].Claim = &original
		in.Mappings = append(in.Mappings, fixed)
		if name == "before-correction" {
			in.KnownAt = earlier
		}
	case "before-revocation", "revoked":
		in.Permit.RevokedAt = in.At.Add(-11 * time.Minute)
		in.Permit.RevocationKnownAt = correction
		if name == "before-revocation" {
			in.KnownAt = earlier
		}
	case "rebound":
		// The new deployment retains its local label and has a valid new
		// catalog event. The old approval cannot follow it across generations.
		old := in.Permit.Deployment
		for i, b := range a.Bindings {
			if b.Endpoint == old {
				a.Bindings[i].BindingID = "bind-router-live-18"
				a.Bindings[i].Evidence = "registered-router-live-18"
			}
		}
		for _, b := range a.Batches {
			for i, f := range b.Facts {
				if b.SourceID == old.SourceID && f.BindingID == old.BindingID && f.ExternalRef == old.ExternalRef {
					b.Facts[i].BindingID = "bind-router-live-18"
				}
			}
			for i, l := range b.Links {
				if l.To == old {
					b.Links[i].To.BindingID = "bind-router-live-18"
				}
			}
		}
	case "conflict":
		in.Permit.AuthorityRef = in.Permit.Runtime.Authority
	case "no-receipt":
		d.Receipts = []delegation.Receipt{}
		d.Transfers = []delegation.Transfer{}
	case "no-transfer":
		d.Transfers = []delegation.Transfer{}
	default:
		return nil, nil, nil, fmt.Errorf("unknown impact scenario")
	}
	a.KnownAt, d.KnownAt = in.KnownAt, in.KnownAt
	mapping, err := json.Marshal(in)
	if err != nil {
		return nil, nil, nil, err
	}
	assets, err := json.Marshal(a)
	if err != nil {
		return nil, nil, nil, err
	}
	events, err := json.Marshal(d)
	return mapping, assets, events, err
}
