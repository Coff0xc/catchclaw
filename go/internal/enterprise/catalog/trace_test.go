package catalog

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

func traceAt(t *testing.T, in Input, q TraceQuery) Traversal {
	t.Helper()
	got, err := Trace(jsonOf(t, in), q)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func reaches(g Traversal, id string) bool {
	return slices.ContainsFunc(g.Nodes, func(n TraceNode) bool { return n.ID == id })
}

func TestTraceConfiguredRoutesAndIndependentActivities(t *testing.T) {
	in := exercise(t)
	q := TraceQuery{RootID: "support-mcp"}
	g := traceAt(t, in, q)
	if g.Summary.Nodes != 20 || g.Summary.Edges != 22 || g.Summary.Cycles != 0 || g.Summary.Truncated ||
		g.Summary.Calls != 3 || g.Summary.Transfers != 1 || g.Summary.Effects != 1 || reaches(g, "external-assistant") {
		t.Fatal(g.Summary)
	}
	edges := map[string]Relation{}
	for _, e := range g.Edges {
		if e.Level != "potential" || e.SourceID != "design" {
			t.Fatal(e)
		}
		edges[e.ID] = e
	}
	for _, n := range g.Nodes {
		id := q.RootID
		for _, e := range n.Path {
			if id != edges[e].From {
				t.Fatalf("disconnected witness for %s", n.ID)
			}
			id = edges[e].To
		}
		if id != n.ID || n.Depth != len(n.Path) || n.ID == "mcp-live" && n.Depth != 2 {
			t.Fatal(n)
		}
	}
	for _, e := range g.Activities {
		if e.From != "agent-support" || e.Level == "potential" || e.OperationRef == "" {
			t.Fatal(e)
		}
	}
	// Both agents share this service. Only one has a call, and the CRM
	// effect and data export went to other destinations.
	r := traceAt(t, in, TraceQuery{RootID: "mcp-live", Direction: "reverse"})
	if !reaches(r, "agent-support") || !reaches(r, "agent-ops") || !reaches(r, "support-mcp") ||
		r.Summary.Nodes != 4 || r.Summary.Edges != 4 || r.Summary.Cycles != 0 || len(r.Activities) != 1 ||
		r.Activities[0].OperationRef != "invoke-01" || r.Activities[0].From != "agent-support" {
		t.Fatalf("wrong reverse projection %+v %+v", r.Summary, r.Activities)
	}
	fromReport, err := TraceReport(project(t, in), q)
	if err != nil || !reflect.DeepEqual(fromReport, g) {
		t.Fatalf("live and replay results disagree: %v", err)
	}
	slices.Reverse(in.Batches)
	slices.Reverse(batch(t, in, "design").Links)
	if !reflect.DeepEqual(g, traceAt(t, in, q)) {
		t.Fatal("delivery order changed the result")
	}
}

func TestTraceRevocationCorrectionAndCycleOnOneGraph(t *testing.T) {
	in := exercise(t)
	original := in.At
	design := batch(t, in, "design")
	agent := mapping(t, in, "registry", "agent-support").Endpoint
	ops := mapping(t, in, "registry", "agent-ops").Endpoint
	design.Links = append(design.Links, Link{From: ops, To: agent, Kind: "delegates_to", At: design.At, Evidence: "loop"},
		Link{From: design.Links[0].From, To: design.Links[0].From, Kind: "depends_on", At: design.At, Evidence: "self"})
	correction := *design
	correction.ID, correction.KnownAt = "design-replacement", original.Add(time.Minute)
	correction.Links = slices.DeleteFunc(slices.Clone(design.Links), func(l Link) bool {
		return l.To == mapping(t, in, "registry", "credential-slot").Endpoint
	})
	in.Batches = append(in.Batches, correction)
	in.KnownAt = original.Add(2 * time.Minute)
	binding := mapping(t, in, "registry", "ticket-update")
	binding.RevokedAt, binding.RevocationKnownAt = original, in.KnownAt
	query := func(at, known time.Time) Traversal {
		return traceAt(t, in, TraceQuery{RootID: "support-mcp", At: at, KnownAt: known})
	}
	before := query(original, original)
	corrected := query(original, correction.KnownAt)
	earlier := query(original.Add(-time.Second), in.KnownAt)
	revoked := query(original, in.KnownAt)
	for _, got := range []Traversal{before, corrected, earlier, revoked} {
		if !reflect.DeepEqual(got.Cycles, [][]string{{"agent-ops", "agent-support"}, {"support-mcp"}}) || got.Summary.Truncated {
			t.Fatalf("cycle traversal failed %+v", got.Cycles)
		}
	}
	if !reaches(before, "credential-slot") || reaches(corrected, "credential-slot") || !reaches(corrected, "ticket-update") ||
		!reaches(earlier, "ticket-update") || reaches(revoked, "ticket-update") || reaches(revoked, "helpdesk") ||
		before.CatalogDigest == corrected.CatalogDigest || corrected.CatalogDigest == revoked.CatalogDigest {
		t.Fatal("effective and knowledge times were conflated")
	}
	if !slices.ContainsFunc(revoked.Gaps, func(g Gap) bool { return g.Reason == "inactive_binding" }) ||
		revoked.Summary.Effects != 1 || !reflect.DeepEqual(before, query(original, original)) {
		t.Fatal("design withdrawal hid a gap, rewrote a historical view or erased an independent receipt")
	}
}

func TestTraceBoundsKeepEvidenceGroupsIntact(t *testing.T) {
	in := exercise(t)
	for _, tc := range []struct {
		q     TraceQuery
		limit string
	}{
		{TraceQuery{RootID: "support-mcp", MaxDepth: 1}, "max_depth"},
		{TraceQuery{RootID: "support-mcp", MaxNodes: 2}, "max_nodes"},
		{TraceQuery{RootID: "support-mcp", MaxEdges: 2}, "max_edges"},
		{TraceQuery{RootID: "agent-support", MaxEdges: 2}, "max_activities"},
	} {
		g := traceAt(t, in, tc.q)
		if !g.Summary.Truncated || !slices.Contains(g.Limits, tc.limit) || len(g.Edges) > g.Query.MaxEdges ||
			len(g.Activities) > g.Query.MaxEdges || len(g.Nodes) > g.Query.MaxNodes ||
			(tc.q.MaxEdges == 2 && (g.Summary.Transfers != 0 || g.Summary.Effects != 0)) {
			t.Fatal(g.Summary, g.Limits)
		}
	}
	report := project(t, in)
	report.Gaps = make([]Gap, 257)
	g, err := TraceReport(report, TraceQuery{RootID: "support-mcp"})
	if err != nil || len(g.Gaps) != 256 || g.Summary.Gaps != 257 || !slices.Contains(g.Limits, "max_gaps") {
		t.Fatal(g.Summary, err)
	}
}

func TestTraceRejectsUnscopedOrMisdatedInput(t *testing.T) {
	in := exercise(t)
	q := TraceQuery{RootID: "agent-support"}
	for _, tc := range []TraceQuery{
		{}, {RootID: "missing"}, {RootID: "agent-support", Direction: "any"},
		{RootID: "agent-support", MaxDepth: 17}, {RootID: "agent-support", MaxNodes: 513},
		{RootID: "agent-support", MaxEdges: -1}, {RootID: "agent-support", MaxEdges: 2049},
		{RootID: "agent-support", At: in.At}, {RootID: "agent-support", KnownAt: in.KnownAt},
		{RootID: "agent-support", At: in.At, KnownAt: in.KnownAt.Add(time.Second)},
		{RootID: "agent-support", At: in.At, KnownAt: in.KnownAt.Add(-time.Second)},
	} {
		if _, err := Trace(Sample(), tc); err == nil {
			t.Fatal(tc)
		}
	}
	current := project(t, in)
	earlier := TraceQuery{RootID: "agent-support", At: in.At.Add(-time.Minute), KnownAt: in.KnownAt}
	if _, err := TraceReport(current, earlier); err == nil {
		t.Fatal("accepted a different cutoff without native input")
	}
	current.Relations[0].SourceID = "other-source"
	if _, err := TraceReport(current, q); err == nil {
		t.Fatal("accepted a relation outside the projection")
	}
	current.Region = "other-region"
	if _, err := TraceReport(current, q); err == nil {
		t.Fatal("accepted an asset from a different scope")
	}
	in.Batches[0].TenantID = "other-tenant"
	if _, err := Trace(jsonOf(t, in), q); err == nil {
		t.Fatal("cross-tenant batch accepted")
	}
}
