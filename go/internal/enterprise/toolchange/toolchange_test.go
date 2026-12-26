package toolchange

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/bits"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func sampleInput(t *testing.T, name string) Input {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	v, err := decode(raw)
	if err != nil {
		t.Fatal(name, err)
	}
	return v
}

func encode(t *testing.T, v Input) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func evaluate(t *testing.T, v Input) Report {
	t.Helper()
	r, err := Evaluate(encode(t, v))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestToolChangeScenarios(t *testing.T) {
	for _, tc := range []struct {
		name                                                                                                   string
		changed, input, output, description, version, affected, expanded, needed, uncovered, requests, minutes int
	}{
		{"default", 1, 1, 1, 1, 1, 4, 0, 4, 1, 2, 18},
		{"key-order", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		{"required", 1, 1, 0, 0, 0, 2, 0, 2, 0, 1, 12},
		{"output", 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 0},
		{"description", 1, 0, 0, 1, 0, 1, 0, 1, 0, 1, 6},
		{"version", 1, 0, 0, 0, 1, 2, 0, 2, 0, 1, 12},
		{"protocol", 1, 0, 0, 0, 1, 2, 0, 2, 0, 1, 12},
		{"missing-edge", 1, 1, 0, 0, 0, 4, 3, 4, 1, 2, 18},
		{"cycle", 1, 1, 0, 0, 0, 2, 0, 2, 0, 1, 12},
		{"before-revocation", 1, 1, 1, 1, 1, 4, 0, 4, 0, 3, 25},
		{"no-source", 1, 1, 1, 1, 1, 4, 0, 4, 4, 0, 0},
		{"both-deployments", 2, 2, 2, 2, 2, 8, 0, 8, 2, 4, 36},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := sampleInput(t, tc.name)
			r := evaluate(t, v)
			want := Summary{Deployments: 2, Changed: tc.changed, InputChanges: tc.input, OutputChanges: tc.output, DescriptionChanges: tc.description,
				VersionChanges: tc.version, ExpectedTasks: 8, Tasks: 8, Calls: 8, Receipts: 6, AffectedCalls: tc.affected, Affected: tc.affected, Expanded: tc.expanded, Needed: tc.needed, Proposed: tc.needed - tc.uncovered,
				Uncovered: tc.uncovered, Recommendations: tc.requests, Minutes: tc.minutes}
			if r.Summary != want || r.Schema != ReportSchema || !r.SuggestionsOnly || r.Scope != v.Scope || !r.At.Equal(v.At) || !r.KnownAt.Equal(v.KnownAt) {
				t.Fatalf("got %+v want %+v", r.Summary, want)
			}
			for _, d := range r.Deployments {
				if !slices.Equal(d.Check.Reverse, d.Check.Full) || len(d.Check.Disagreements) != 0 {
					t.Fatal(d.Check)
				}
				for _, f := range d.Impacts {
					if !strings.HasPrefix(f.TaskID, d.DeploymentID+"-") || f.Headline.EN == "" || f.Headline.ZH == "" || f.Action.EN == "" || f.Action.ZH == "" {
						t.Fatal(f)
					}
				}
			}
		})
	}
	raw, err := Scenario("default")
	if err != nil || !bytes.Equal(Sample(), raw) {
		t.Fatal(err)
	}
	if _, err = Scenario("unknown"); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
}

func TestToolChangeDimensionNormalization(t *testing.T) {
	v := sampleInput(t, "key-order")
	d := &v.Deployments[0]
	d.Baseline.Tool.InputSchema = json.RawMessage(`{"type":"object","required":["a","b"],"properties":{"a":{"type":"array","items":{"type":"integer","minimum":-2,"maximum":7}},"b":{"type":"string","enum":["fixed-private","b"]}}}`)
	d.Candidate.Tool.InputSchema = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":true,"required":["b","a"],"properties":{"b":{"type":"string","enum":["b","fixed-private"]},"a":{"items":{"maximum":7,"minimum":-2,"type":"integer"},"type":"array"}}}`)
	if r := evaluate(t, v); r.Summary.Changed != 0 {
		t.Fatal(r)
	}
	d.Candidate.Tool.InputSchema = json.RawMessage(`{"type":"object","required":["b"],"properties":{"a":{"type":"array","items":{"type":"integer","minimum":-2,"maximum":8,"description":"wording-private"}},"b":{"type":"string","enum":["changed-private","b"]}}}`)
	d.Candidate.Tool.Title = "title-private"
	d.Candidate.Tool.OutputSchema = json.RawMessage(`{"type":"array","items":{"type":"null"}}`)
	r := evaluate(t, v)
	if r.Summary.InputChanges != 3 || r.Summary.DescriptionChanges != 2 || r.Summary.OutputChanges == 0 {
		t.Fatal(r.Deployments[0])
	}
	raw, err := json.Marshal(r)
	if err != nil || bytes.Contains(raw, []byte("private")) {
		t.Fatal("private values echoed", err)
	}
	d.Candidate.Protocol = PreviousProtocol
	if _, err := Evaluate(encode(t, v)); !errors.Is(err, ErrSchema) {
		t.Fatal(err)
	}
	d.Candidate.Tool.OutputSchema = nil
	if r := evaluate(t, v); r.Summary.OutputChanges == 0 || r.Summary.VersionChanges != 1 {
		t.Fatal(r)
	}
}

func TestToolChangeUnsupportedDialect(t *testing.T) {
	v := sampleInput(t, "key-order")
	for _, schema := range []string{
		`{"type":"string"}`, `{"type":["object","null"]}`, `{"type":"object","$ref":"#"}`,
		`{"type":"object","$schema":"other"}`, `{"type":"object","additionalProperties":{}}`,
		`{"type":"object","required":["absent"]}`, `{"type":"object","properties":{"a":{"type":"array"}}}`,
		`{"type":"object","minimum":1}`, `{"type":"object","properties":{"a":{"type":"string","enum":["same","same"]}}}`,
		`{"type":"object","properties":{"a":{"type":"number","minimum":1.25}}}`,
		`{"type":"object","properties":{"a":{"type":"string","minLength":3,"maxLength":2}}}`,
		`{"type":"object","properties":{"a":{"type":"integer","minimum":1000000000001}}}`,
		`{"type":"object","properties":{"a":{"type":"array","items":{"type":"array","items":{"type":"array","items":{"type":"array","items":{"type":"array","items":{"type":"null"}}}}}}}}`,
	} {
		v.Deployments[0].Baseline.Tool.InputSchema = json.RawMessage(schema)
		if _, err := Evaluate(encode(t, v)); err == nil {
			t.Fatal("accepted", schema)
		}
	}
}

func TestToolChangeExactImpact(t *testing.T) {
	v := sampleInput(t, "required")
	r := evaluate(t, v)
	d := r.Deployments[0]
	if d.Changes[0] != (Change{Part: "input", Path: "/inputSchema/required/scope", Kind: "added", After: "true"}) {
		t.Fatal(d.Changes)
	}
	f := d.Impacts[0]
	expected := []string{"input", "need.request", "need.permission", "validator.support-validator-authorize", "claim.support-claim-authorize", "task.support-authorize"}
	if f.TaskID != "support-authorize" || len(f.Paths) != 1 || !slices.Equal(f.Paths[0].Nodes, expected) ||
		!slices.Equal(f.Evidence, []string{"support-evidence-permission", "support-evidence-request"}) ||
		!slices.Equal(d.Plan[0].TaskIDs, []string{"support-authorize", "support-read"}) {
		t.Fatal(f, d.Plan)
	}
	// Verify disagreement detection with a deliberately damaged reverse index.
	g := v.Deployments[0].Graph
	idx := buildGraph(g)
	delete(idx.children, "need.permission")
	cmp := reconcile(g, idx, set{"input": true})
	if !cmp.gaps["replay_mismatch"] || !slices.Equal(cmp.check.Disagreements, []string{"support-authorize"}) {
		t.Fatal(cmp)
	}
}

func TestToolChangeGraphGaps(t *testing.T) {
	for _, tt := range []struct {
		name, why string
		edit      func(*Graph)
	}{
		{"unpublished", "incomplete_graph", func(g *Graph) { g.Complete = false }},
		{"undeclared", "missing_tasks", func(g *Graph) { g.ExpectedTasks++ }},
		{"edge", "missing_edges", func(g *Graph) { g.Tasks[3].Needs = []string{} }},
		{"dangling", "missing_need", func(g *Graph) { g.Tasks[2].Needs = []string{"new-ref"} }},
		{"missing-ancestor", "missing_need", func(g *Graph) { g.Needs[1].DependsOn = []string{"need.absent"} }},
		{"closed-cycle", "unrooted_need", func(g *Graph) { g.Needs[0].DependsOn = []string{"need.permission"}; g.Needs[0].ExpectedEdges = 1 }},
		{"no-path", "missing_dimension", func(g *Graph) { g.Needs[0].DependsOn = []string{"version"}; g.Needs[0].ExpectedEdges = 1 }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := sampleInput(t, "required")
			tt.edit(&v.Deployments[0].Graph)
			r := evaluate(t, v)
			if r.Summary.Affected != 4 || r.Summary.Disagreements != 0 || len(r.Deployments[1].Impacts) != 0 || !slices.Contains(r.Deployments[0].Expansion, tt.why) {
				t.Fatal(r)
			}
			for _, f := range r.Deployments[0].Impacts {
				if f.Mode == "expanded" && len(f.Paths) > 0 {
					t.Fatal(f)
				}
			}
		})
	}
}

func TestToolChangeSourceAuthority(t *testing.T) {
	for _, tt := range []struct {
		why  string
		edit func(*Offer, *Deployment)
	}{
		{"source_revoked", func(o *Offer, _ *Deployment) {
			o.Permit.RevokedAt = when(12, 5)
			o.Permit.RevocationKnownAt = when(12, 25)
		}},
		{"outside_window", func(o *Offer, _ *Deployment) { o.Permit.ValidUntil = when(12, 30) }},
		{"unavailable", func(o *Offer, _ *Deployment) { o.Permit.KnownAt = when(13, 0) }},
		{"self_approved", func(o *Offer, _ *Deployment) { o.Permit.AuthorityRef = o.SourceRef }},
		{"grant_mismatch", func(o *Offer, _ *Deployment) { o.Permit.SourceRef = "wrong" }},
		{"grant_mismatch", func(o *Offer, _ *Deployment) { o.Permit.Needs = []string{"receipt"} }},
		{"wrong_candidate", func(o *Offer, _ *Deployment) { o.Permit.ToolRevision = "past" }},
		{"wrong_candidate", func(o *Offer, d *Deployment) { o.CandidateRef = d.Baseline.EvidenceRef }},
		{"not_allowlisted", func(o *Offer, _ *Deployment) {
			o.Needs = []string{"guidance", "request"}
			o.Permit.Needs = slices.Clone(o.Needs)
		}},
		{"outside_review", func(o *Offer, d *Deployment) {
			o.Needs = []string{"guidance", "request"}
			o.Permit.Needs = slices.Clone(o.Needs)
			d.Graph.Needs[0].ApprovedSources = append(d.Graph.Needs[0].ApprovedSources, o.SourceRef)
		}},
		{"no_approved_source", func(_ *Offer, d *Deployment) { d.Graph.Needs[3].ApprovedSources = []string{} }},
	} {
		t.Run(tt.why, func(t *testing.T) {
			v := sampleInput(t, "description")
			d := &v.Deployments[0]
			tt.edit(&d.Offers[3], d)
			r := evaluate(t, v)
			if r.Summary.Uncovered != 1 || r.Summary.Recommendations != 0 || r.Summary.Minutes != 0 ||
				!slices.Contains(r.Deployments[0].Uncovered[0].Reasons, tt.why) || !slices.Equal(r.Deployments[0].Impacts[0].Uncovered, []string{"guidance"}) {
				t.Fatal(r)
			}
		})
	}
}

func TestToolChangeShowsEntireApprovedBundleOnOverlap(t *testing.T) {
	v := sampleInput(t, "default")
	d := &v.Deployments[0]
	guides := &d.Offers[3]
	guides.Needs = append(guides.Needs, "request")
	guides.Permit.Needs = slices.Clone(guides.Needs)
	d.Graph.Needs[0].ApprovedSources = append(d.Graph.Needs[0].ApprovedSources, guides.SourceRef)
	// Make the joint request indispensable for permission.
	d.Offers[1].Minutes = 30
	plan := evaluate(t, v).Deployments[0].Plan
	if len(plan) != 2 || !slices.Equal(plan[0].Needs, []string{"guidance", "request"}) ||
		!slices.Equal(plan[1].Needs, []string{"permission"}) ||
		!slices.Equal(plan[1].AuthorizedNeeds, []string{"permission", "request"}) {
		t.Fatalf("invisible bundled read or duplicated task credit: %+v", plan)
	}
}

func TestToolChangeMinimumCover(t *testing.T) {
	// Exhaust all subsets on independent small fixtures. The production
	// planner indexes evidence items instead of enumerating request subsets.
	cases := 0
	for n := 1; n <= 9; n++ {
		for range 60 {
			options := make([]option, n)
			target := 0
			for i := range options {
				cases++
				options[i] = option{offer: Offer{Minutes: 1 + (cases*17+i*i)%15}, mask: 1 + (cases*31+i*i*7)%63}
				target |= options[i].mask
			}
			got := minimum(options, target)
			best := 100000
			var chosen []int
			for subset := 1; subset < 1<<n; subset++ {
				mask, cost := 0, 0
				var ids []int
				for i, o := range options {
					if subset&(1<<i) == 0 {
						continue
					}
					mask |= o.mask
					cost += o.offer.Minutes
					ids = append(ids, i)
				}
				if mask == target && (cost < best || cost == best && (len(ids) < len(chosen) || len(ids) == len(chosen) && slices.Compare(ids, chosen) < 0)) {
					best, chosen = cost, ids
				}
			}
			selected := []int{}
			for i := range options {
				if got.selected&(1<<i) != 0 {
					selected = append(selected, i)
				}
			}
			if best != got.minutes || !slices.Equal(chosen, selected) {
				t.Fatal(options, target, got, best, chosen)
			}
		}
	}
	all := make([]option, MaxOffers)
	for i := range all {
		all[i] = option{offer: Offer{Minutes: 1440}, mask: 1 << (i % MaxNeeds)}
	}
	if got := minimum(all, (1<<MaxNeeds)-1); bits.OnesCount(got.selected) != MaxNeeds || got.minutes != MaxNeeds*1440 {
		t.Fatal(got)
	}
}

func TestToolChangeDeterminism(t *testing.T) {
	v := sampleInput(t, "both-deployments")
	want := evaluate(t, v)
	slices.Reverse(v.Deployments)
	for i := range v.Deployments {
		d := &v.Deployments[i]
		slices.Reverse(d.History.Calls)
		slices.Reverse(d.History.Receipts)
		slices.Reverse(d.Graph.Needs)
		slices.Reverse(d.Graph.Tasks)
		slices.Reverse(d.Offers)
		for j := range d.Graph.Needs {
			slices.Reverse(d.Graph.Needs[j].DependsOn)
		}
		for j := range d.Offers {
			slices.Reverse(d.Offers[j].Needs)
		}
	}
	if got := evaluate(t, v); !reflect.DeepEqual(want, got) {
		t.Fatal(got)
	}
}

func TestToolChangeHistoricalReceipt(t *testing.T) {
	v := sampleInput(t, "default")
	// Receipt knowledge may arrive before the caller's export.
	v.Deployments[0].History.Calls[0].KnownAt = when(11, 10)
	r := evaluate(t, v)
	d := r.Deployments[0]
	input := v.Deployments[0]
	if !d.BaselineKnownAt.Equal(input.Baseline.KnownAt) || !d.CandidateKnownAt.Equal(input.Candidate.KnownAt) ||
		!d.GraphAt.Equal(input.Graph.At) || !d.GraphKnownAt.Equal(input.Graph.KnownAt) {
		t.Fatalf("lost source clocks: %+v", d)
	}
	if d.ServiceRef != r.Deployments[1].ServiceRef || d.ToolRef == r.Deployments[1].ToolRef || d.Name != r.Deployments[1].Name {
		t.Fatal("not independent deployments of a shared service")
	}
	for _, f := range d.Impacts {
		if len(f.History) != 1 {
			t.Fatal(f)
		}
		h := f.History[0]
		if h.KnownAt.Before(h.At) || (f.TaskID == "support-read" && !h.KnownAt.Equal(when(11, 10))) {
			t.Fatal("lost call knowledge time", h)
		}
		if h.DefinitionRef != d.BaselineRef || h.ID != "call-"+f.TaskID || h.ToolRevision != d.BaselineRevision || h.CallRef != "request-"+f.TaskID {
			t.Fatal(h)
		}
		if f.TaskID == "support-deliver" {
			if h.ReceiptRef != "" || !h.ReceiptAt.IsZero() || !h.ReceiptKnownAt.IsZero() {
				t.Fatal("invented receipt", h)
			}
		} else if h.ReceiptRef != "received-"+f.TaskID || h.ReceiptAt.Before(h.At) || !h.ReceiptKnownAt.Equal(when(10, 30)) {
			t.Fatal(h)
		}
	}
	v.Deployments[0].History.Calls = []Call{}
	v.Deployments[0].History.Receipts = []Call{}
	noCalls := evaluate(t, v)
	if noCalls.Summary.AffectedCalls != 0 || !reflect.DeepEqual(d.Plan, noCalls.Deployments[0].Plan) ||
		!reflect.DeepEqual(d.Uncovered, noCalls.Deployments[0].Uncovered) {
		t.Fatal("historical receipts altered proposed evidence")
	}
}
