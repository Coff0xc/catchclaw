package changeimpact

import (
	"encoding/json"
	"slices"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The index stores dependency postings, never a task decision. Bins are
// deployment-local. Binding and actor must also match the primary route.
type posting struct {
	DeploymentID string `json:"deployment_id"`
	BindingID    string `json:"binding_id"`
	AgentID      string `json:"agent_id"`
	Part         string `json:"part"`
	TaskID       string `json:"task_id"`
	Action       string `json:"action,omitempty"`
	Units        int    `json:"units,omitempty"`
}

type index struct {
	Schema        string    `json:"schema"`
	PrimaryDigest string    `json:"primary_digest"`
	Edges         []posting `json:"edges"`
	Digest        string    `json:"digest"`
}

func (idx index) encode() (json.RawMessage, error) {
	var err error
	idx.Digest, err = evidence.HashValue(idx.Edges)
	if err != nil {
		return nil, err
	}
	return json.Marshal(idx)
}

func edge(m Route, part string) posting {
	p := posting{DeploymentID: m.DeploymentID, BindingID: m.BindingID, AgentID: m.AgentID, Part: part, TaskID: m.TaskID}
	if part == "policy" {
		p.Action, p.Units = m.Action, m.Units
	}
	return p
}

// BuildIndex returns just the optional index. A caller can attach it to
// the original bundle. Never build new postings from uncertain evidence.
func BuildIndex(raw []byte) (json.RawMessage, error) {
	x, err := decode(raw)
	if err != nil {
		return nil, err
	}
	idx := index{Schema: IndexSchema, PrimaryDigest: x.digest, Edges: []posting{}}
	for i, t := range x.tools.Deployments {
		c := x.bind(t)
		if len(c.review.Gaps) > 0 {
			return nil, ErrInput
		}
		for _, task := range x.in.Tools.Deployments[i].Graph.Tasks {
			if x.routeGap(c, task.ID) != "" {
				return nil, ErrInput
			}
			m := x.current[task.ID]
			idx.Edges = append(idx.Edges, edge(m, "tool"), edge(m, "policy"))
			if m.ModelID != "" {
				idx.Edges = append(idx.Edges, edge(m, "model"))
			}
		}
	}
	return idx.encode()
}

type lane struct{ deployment, part string }
type postings map[lane][]posting

func (x *sources) openIndex(tasks map[string]*Task) (postings, []string) {
	raw := x.in.Index
	if len(raw) == 0 {
		return nil, []string{"index_missing"}
	}
	var idx index
	if len(raw) > 128<<10 || !exact(raw, &idx) || idx.Schema != IndexSchema || idx.Edges == nil || len(idx.Edges) > maxTasks*3 {
		return nil, []string{"index_damaged"}
	}
	digest, err := evidence.HashValue(idx.Edges)
	if err != nil || digest != idx.Digest {
		return nil, []string{"index_damaged"}
	}
	if idx.PrimaryDigest != x.digest {
		return nil, []string{"index_stale"}
	}

	bins := postings{}
	seen := map[lane]bool{}
	var reasons []string
	for _, p := range idx.Edges {
		// Even diagnostics must not reintroduce data from another scope.
		t := tasks[p.TaskID]
		if t == nil || t.DeploymentID != p.DeploymentID || t.BindingID != p.BindingID || t.AgentID != p.AgentID {
			reasons = append(reasons, "index_binding_mismatch")
			continue
		}
		if len(t.Gaps) > 0 {
			continue
		}
		m := x.current[t.TaskID]
		key := lane{p.TaskID, p.Part}
		if seen[key] || p.Part != "tool" && p.Part != "policy" && (p.Part != "model" || m.ModelID == "") {
			reasons = append(reasons, "index_damaged")
			continue
		}
		seen[key] = true
		if p != edge(m, p.Part) {
			reasons = append(reasons, "index_mismatch")
		}
		bin := lane{p.DeploymentID, p.Part}
		bins[bin] = append(bins[bin], p)
	}
	for id, t := range tasks {
		if len(t.Gaps) > 0 {
			continue
		}
		if !seen[lane{id, "tool"}] || !seen[lane{id, "policy"}] || x.current[id].ModelID != "" && !seen[lane{id, "model"}] {
			reasons = append(reasons, "index_edge_missing")
		}
	}
	return bins, unique(reasons)
}

// Read only the changed dimensions. For a threshold update, exactly the
// interval (smaller, larger] needs review among still-allowed actions.
func (bins postings) affected(c *context, tasks map[string]*Task) {
	if len(c.review.Gaps) > 0 {
		return
	}
	b, a := c.deployment.Baseline, c.deployment.Candidate
	id := c.review.DeploymentID
	add := func(p posting, why string) {
		t := tasks[p.TaskID]
		t.IncrementalReasons = append(t.IncrementalReasons, why)
	}
	if len(c.tool.Changes) > 0 {
		for _, p := range bins[lane{id, "tool"}] {
			if slices.Contains(c.tool.Check.Reverse, p.TaskID) {
				add(p, "tool.contract")
			}
		}
	}
	if b.ModelRevision != a.ModelRevision {
		for _, p := range bins[lane{id, "model"}] {
			add(p, "model.revision")
		}
	}
	if b.ApprovalAbove == a.ApprovalAbove && slices.Equal(b.AllowedActions, a.AllowedActions) {
		return
	}
	for _, p := range bins[lane{id, "policy"}] {
		_, was := slices.BinarySearch(b.AllowedActions, p.Action)
		_, now := slices.BinarySearch(a.AllowedActions, p.Action)
		if was != now {
			add(p, "policy.action")
		} else if was && p.Units > min(b.ApprovalAbove, a.ApprovalAbove) && p.Units <= max(b.ApprovalAbove, a.ApprovalAbove) {
			add(p, "policy.approval")
		}
	}
}
