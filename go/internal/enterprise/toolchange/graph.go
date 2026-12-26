package toolchange

import (
	"maps"
	"slices"
	"strings"
)

type set map[string]bool

func (s set) list() []string {
	if len(s) == 0 {
		return []string{}
	}
	return slices.Sorted(maps.Keys(s))
}

type graphIndex struct {
	needs    map[string]Need
	children map[string][]string
	gaps     set
}

func (g graphIndex) edge(parent, child string) {
	g.children[parent] = append(g.children[parent], child)
}

func buildGraph(g Graph) graphIndex {
	idx := graphIndex{needs: map[string]Need{}, children: map[string][]string{}, gaps: set{}}
	if !g.Complete {
		idx.gaps["incomplete_graph"] = true
	}
	if len(g.Tasks) < g.ExpectedTasks {
		idx.gaps["missing_tasks"] = true
	}
	for _, n := range g.Needs {
		idx.needs[n.ID] = n
	}
	for _, n := range g.Needs {
		if len(n.DependsOn) < n.ExpectedEdges {
			idx.gaps["missing_edges"] = true
		}
		for _, parent := range n.DependsOn {
			if !part(parent) {
				if _, ok := idx.needs[strings.TrimPrefix(parent, "need.")]; !ok {
					idx.gaps["missing_need"] = true
				}
			}
			idx.edge(parent, "need."+n.ID)
		}
	}
	for _, t := range g.Tasks {
		if len(t.Needs) < t.ExpectedNeeds {
			idx.gaps["missing_edges"] = true
		}
		for _, id := range t.Needs {
			if _, ok := idx.needs[id]; !ok {
				idx.gaps["missing_need"] = true
			}
			idx.edge("need."+id, "validator."+t.ValidatorID)
		}
		idx.edge("validator."+t.ValidatorID, "claim."+t.ClaimID)
		idx.edge("claim."+t.ClaimID, "task."+t.ID)
	}
	for _, children := range idx.children {
		slices.Sort(children)
	}
	return idx
}

// BFS visits each node at most once per dimension, including when a rooted
// cycle occurs. A path is one deterministic shortest witness, not every path.
func (idx graphIndex) reverse(root string) map[string][]string {
	routes := map[string][]string{root: {root}}
	queue := []string{root}
	for len(queue) > 0 {
		head := queue[0]
		queue = queue[1:]
		for _, next := range idx.children[head] {
			if _, ok := routes[next]; ok {
				continue
			}
			routes[next] = append(slices.Clone(routes[head]), next)
			queue = append(queue, next)
		}
	}
	return routes
}

// Replay the original forward declarations from a single task. This check
// intentionally never uses the reverse index, its visited set, or its paths.
func fullReplay(g Graph, t Task, changes set) set {
	seen, found := set{}, set{}
	pending := slices.Clone(t.Needs)
	for len(pending) > 0 {
		id := pending[0]
		pending = pending[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		for _, n := range g.Needs {
			if n.ID != id {
				continue
			}
			for _, x := range n.DependsOn {
				if parent, ok := strings.CutPrefix(x, "need."); ok {
					pending = append(pending, parent)
				} else if changes[x] {
					found[x] = true
				}
			}
		}
	}
	return found
}

type trace struct {
	paths map[string][]Path
	check Comparison
	gaps  set
}

func indexed(idx graphIndex, changes set) map[string][]Path {
	paths := map[string][]Path{}
	reached := set{}
	for _, root := range dimensions {
		for node, route := range idx.reverse(root) {
			reached[node] = true
			if id, task := strings.CutPrefix(node, "task."); task && changes[root] {
				paths[id] = append(paths[id], Path{Part: root, Nodes: route})
			}
		}
	}
	for id := range idx.needs {
		if !reached["need."+id] {
			idx.gaps["unrooted_need"] = true
		}
	}
	return paths
}

func reconcile(g Graph, idx graphIndex, changes set) trace {
	paths := indexed(idx, changes)
	reverse, full, disagree, seen := set{}, set{}, set{}, set{}
	for _, t := range g.Tasks {
		parts := set{}
		for _, p := range paths[t.ID] {
			parts[p.Part] = true
			seen[p.Part] = true
		}
		replay := fullReplay(g, t, changes)
		if len(parts) > 0 {
			reverse[t.ID] = true
		}
		if len(replay) > 0 {
			full[t.ID] = true
		}
		if !maps.Equal(parts, replay) {
			disagree[t.ID] = true
			idx.gaps["replay_mismatch"] = true
		}
	}
	for root := range changes {
		if !seen[root] {
			idx.gaps["missing_dimension"] = true
		}
	}
	return trace{paths: paths, gaps: idx.gaps, check: Comparison{Reverse: reverse.list(), Full: full.list(), Disagreements: disagree.list()}}
}

func (idx graphIndex) closure(ids []string) []string {
	seen := set{}
	pending := slices.Clone(ids)
	for len(pending) > 0 {
		id := pending[0]
		pending = pending[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		for _, parent := range idx.needs[id].DependsOn {
			if dep, ok := strings.CutPrefix(parent, "need."); ok {
				pending = append(pending, dep)
			}
		}
	}
	return seen.list()
}

func impacts(g Graph, changes []Change) (trace, []Impact) {
	idx := buildGraph(g)
	changed := set{}
	for _, c := range changes {
		changed[c.Part] = true
	}
	tr := reconcile(g, idx, changed)
	affected := []Impact{}
	if len(changed) == 0 {
		return tr, affected
	}
	for _, t := range g.Tasks {
		paths := tr.paths[t.ID]
		if len(paths) == 0 && len(tr.gaps) == 0 {
			continue
		}
		mode := "linked"
		if len(paths) == 0 {
			mode = "expanded"
			paths = []Path{}
		}
		needs := idx.closure(t.Needs)
		refs := []string{}
		for _, id := range needs {
			if n, ok := idx.needs[id]; ok {
				refs = append(refs, n.EvidenceRef)
			}
		}
		affected = append(affected, Impact{TaskID: t.ID, ClaimID: t.ClaimID, ValidatorID: t.ValidatorID, Mode: mode, Paths: paths, Needs: needs, Evidence: refs, Offers: []string{}, Uncovered: []string{}})
	}
	slices.SortFunc(affected, func(a, b Impact) int { return strings.Compare(a.TaskID, b.TaskID) })
	return tr, affected
}
