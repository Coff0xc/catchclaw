package impact

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
)

func jsonOf(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type fixture struct {
	mapping Input
	assets  catalog.Input
	events  delegation.Document
}

func exercise(t *testing.T, name string) fixture {
	t.Helper()
	mapping, a, d, err := Samples(name)
	if err != nil {
		t.Fatal(err)
	}
	body, err := Scenario(name)
	if err != nil || !bytes.Equal(mapping, body) {
		t.Fatal("inconsistent templates", name)
	}
	var f fixture
	if json.Unmarshal(mapping, &f.mapping) != nil || json.Unmarshal(a, &f.assets) != nil || json.Unmarshal(d, &f.events) != nil {
		t.Fatal("invalid exercise")
	}
	return f
}

func (f fixture) reports(t *testing.T) (catalog.Report, delegation.Report) {
	t.Helper()
	a, err := catalog.Evaluate(jsonOf(t, f.assets))
	if err != nil {
		t.Fatal(err)
	}
	d, err := delegation.Evaluate(jsonOf(t, f.events))
	if err != nil {
		t.Fatal(err)
	}
	return a, d
}

func (f fixture) evaluate(t *testing.T) Report {
	t.Helper()
	a, d := f.reports(t)
	beforeA, beforeD := jsonOf(t, a), jsonOf(t, d)
	out, err := Evaluate(jsonOf(t, f.mapping), a, d)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeA, jsonOf(t, a)) || !bytes.Equal(beforeD, jsonOf(t, d)) {
		t.Fatal("source reports were mutated")
	}
	return out
}

func TestPairedExercise(t *testing.T) {
	raw, a, d, err := Samples("default")
	if err != nil || !bytes.Equal(raw, Sample()) {
		t.Fatal("invalid default exercise", err)
	}
	assets, err := catalog.Evaluate(a)
	if err != nil {
		t.Fatal(err)
	}
	events, err := delegation.Evaluate(d)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Evaluate(raw, assets, events)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("summary %+v", r.Summary)
	if r.Summary != (Summary{Configured: 2, Observed: 1, Called: 2, Linked: 2, Effects: 2, Delivered: 1}) || len(r.Agents) != 2 || len(r.Links) != 2 {
		t.Fatalf("unexpected links %+v gaps %+v delegation %+v", r.Links, r.Gaps, events.Findings)
	}
	if r.Agents[0].AgentID != "case-analyst" || !r.Agents[0].Configured || r.Agents[0].Called != 0 || r.Agents[0].Linked != 0 || r.Agents[0].Effects != 0 {
		t.Fatal("potential incorrectly attributed", r.Agents)
	}
	if r.Links[0].TransferID != "delivery-0" || r.Links[0].ReceiptID != "receipt-0" || r.Links[1].Transfer != "not_requested" {
		t.Fatal(r.Links)
	}
	for _, l := range r.Links {
		if !slices.ContainsFunc(assets.Relations, func(e catalog.Relation) bool {
			return l.RelationID == e.ID && l.AgentID == e.From && l.DeploymentID == e.To && l.OperationID == e.OperationRef
		}) ||
			!slices.ContainsFunc(events.Findings, func(f delegation.Finding) bool {
				return l.FindingID == f.ID && l.CallID == f.CallID && l.Actor == f.Delegate && l.ReceiptID == f.ReceiptID
			}) {
			t.Fatal("broken backlink", l)
		}
	}
}

func TestScenarioMatrix(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		linked, effects, delivery int
	}{
		{"default", 2, 2, 1}, {"missing", 0, 0, 0}, {"unbound", 0, 0, 0}, {"before-correction", 1, 1, 0}, {"corrected", 2, 2, 1},
		{"before-revocation", 2, 2, 1}, {"revoked", 0, 0, 0}, {"rebound", 0, 0, 0}, {"conflict", 0, 0, 0}, {"no-receipt", 2, 0, 0}, {"no-transfer", 2, 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := exercise(t, tc.name)
			r := f.evaluate(t)
			t.Logf("%s %+v", tc.name, r.Summary)
			if r.Summary.Configured != 2 || r.Summary.Observed != 1 || r.Summary.Called != 2 || r.Summary.Linked != tc.linked || r.Summary.Effects != tc.effects || r.Summary.Delivered != tc.delivery ||
				len(r.Links) != tc.linked || r.Summary.Pending != len(r.Gaps) {
				t.Fatal(r.Summary, r.Gaps)
			}
			if tc.delivery == 0 && len(r.Gaps) == 0 {
				t.Fatal("missing evidence not explained")
			}
			for _, g := range r.Gaps {
				if g.Action.EN == "" || g.Action.ZH == "" {
					t.Fatal("missing guidance", g)
				}
			}
		})
	}
	if _, err := Scenario("other"); err == nil {
		t.Fatal("unrecognized scenario accepted")
	}
}
