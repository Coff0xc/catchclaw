package catalog

import (
	"cmp"
	"errors"
	"slices"
)

type traceIndex struct {
	assets map[string]Registration
	next   map[string][]Relation
	calls  []Relation
	events map[string][]Relation
}

func (q TraceQuery) step(r Relation) (string, string) {
	if q.Direction == "reverse" {
		return r.To, r.From
	}
	return r.From, r.To
}

func indexTrace(current Report, q TraceQuery) (traceIndex, error) {
	x := traceIndex{assets: map[string]Registration{}, next: map[string][]Relation{}, events: map[string][]Relation{}}
	for _, a := range current.Assets {
		if a.Key != stableID(current.Scope, "asset", a.ID) || x.assets[a.ID].ID != "" {
			return x, errors.New("asset identity does not match this catalog")
		}
		x.assets[a.ID] = a.Registration
	}
	if x.assets[q.RootID].ID == "" {
		return x, errors.New("trace root must be a registered asset ID")
	}
	sources := map[string]SourceStatus{}
	for _, s := range current.Sources {
		sources[s.ID] = s
	}
	for _, r := range current.Relations {
		from, _ := q.step(r)
		source := sources[r.SourceID]
		if source.Role != r.Level || source.State != "reported" || source.BatchID == "" ||
			source.KnownAt.After(q.KnownAt) || source.At.After(q.At) || r.At.After(source.At) ||
			x.assets[r.From].ID == "" || x.assets[r.To].ID == "" || !slices.Contains(r.Evidence, source.BatchID) {
			return x, errors.New("relation does not match the selected catalog projection")
		}
		switch r.Level {
		case "potential":
			x.next[from] = append(x.next[from], r)
		case "called":
			x.calls = append(x.calls, r)
		case "transferred", "business_effect":
			x.events[r.OperationRef] = append(x.events[r.OperationRef], r)
		default:
			return x, errors.New("unsupported relation evidence level")
		}
	}
	for _, edges := range x.next {
		slices.SortFunc(edges, func(a, b Relation) int {
			_, left := q.step(a)
			_, right := q.step(b)
			return cmp.Or(cmp.Compare(left, right), cmp.Compare(a.ID, b.ID))
		})
	}
	return x, nil
}

// Nodes doubles as the BFS queue. The first visit gives a reproducible
// shortest witness. Preserve other reached edges, including shared services
// and back edges, without enqueuing the same registration again.
func (t *Traversal) walk(x traceIndex) {
	q := t.Query
	t.Nodes = []TraceNode{{Registration: x.assets[q.RootID], Path: []string{}}}
	seen := map[string]bool{q.RootID: true}
	limits := map[string]bool{}
	for i := 0; i < len(t.Nodes); i++ {
		node := t.Nodes[i]
		for _, r := range x.next[node.ID] {
			_, dest := q.step(r)
			switch {
			case !seen[dest] && node.Depth == q.MaxDepth:
				limits["max_depth"] = true
			case !seen[dest] && len(t.Nodes) == q.MaxNodes:
				limits["max_nodes"] = true
			case len(t.Edges) == q.MaxEdges:
				limits["max_edges"] = true
			default:
				t.Edges = append(t.Edges, r)
				if !seen[dest] {
					seen[dest] = true
					t.Nodes = append(t.Nodes, TraceNode{
						Registration: x.assets[dest], Depth: node.Depth + 1,
						Path: append(slices.Clone(node.Path), r.ID),
					})
				}
			}
		}
	}
	// Activities never expand a path. Include the entire evidence group or
	// omit it, so a budget boundary cannot detach a receipt from its call.
	for _, call := range x.calls {
		subject, _ := q.step(call)
		if !seen[subject] {
			continue
		}
		events := x.events[call.OperationRef]
		if len(t.Activities)+1+len(events) > q.MaxEdges {
			limits["max_activities"] = true
			continue
		}
		t.Activities = append(t.Activities, call)
		t.Summary.Calls++
		for _, e := range events {
			t.Activities = append(t.Activities, e)
			if e.Level == "transferred" {
				t.Summary.Transfers++
			} else {
				t.Summary.Effects++
			}
		}
	}
	t.Summary.Gaps = len(t.Gaps)
	if len(t.Gaps) > 256 {
		t.Gaps = t.Gaps[:256]
		limits["max_gaps"] = true
	}
	for limit := range limits {
		t.Limits = append(t.Limits, limit)
	}
	slices.Sort(t.Limits)
	t.Cycles = cyclicComponents(t.Nodes, t.Edges)
	t.Summary.Nodes, t.Summary.Edges, t.Summary.Cycles = len(t.Nodes), len(t.Edges), len(t.Cycles)
	t.Summary.Truncated = len(t.Limits) > 0
}

// A second route to a shared dependency is not a loop. Two DFS passes over
// at most 512 reached registrations isolate strongly connected components,
// counting a singleton only if it has a self-edge.
func cyclicComponents(nodes []TraceNode, edges []Relation) [][]string {
	out, in := map[string][]string{}, map[string][]string{}
	for _, e := range edges {
		out[e.From] = append(out[e.From], e.To)
		in[e.To] = append(in[e.To], e.From)
	}
	seen := map[string]bool{}
	var visit func(map[string][]string, string, *[]string)
	visit = func(next map[string][]string, id string, order *[]string) {
		if seen[id] {
			return
		}
		seen[id] = true
		for _, dest := range next[id] {
			visit(next, dest, order)
		}
		*order = append(*order, id)
	}
	var order []string
	for _, n := range nodes {
		visit(out, n.ID, &order)
	}
	clear(seen)
	slices.Reverse(order)
	cycles := [][]string{}
	for _, id := range order {
		if seen[id] {
			continue
		}
		var component []string
		visit(in, id, &component)
		if len(component) > 1 || slices.Contains(out[id], id) {
			slices.Sort(component)
			cycles = append(cycles, component)
		}
	}
	slices.SortFunc(cycles, slices.Compare[[]string])
	return cycles
}
