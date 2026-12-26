package changeimpact

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"testing"
)

func TestChangeImpactDerivedFailures(t *testing.T) {
	for _, tc := range []struct {
		name, why string
		edit      func(*index)
	}{
		{"unknown reader", "index_damaged", func(i *index) { i.Schema = "unsupported/v2" }},
		{"duplicate", "index_damaged", func(i *index) { i.Edges = append(i.Edges, i.Edges[0]) }},
		{"cross-deployment", "index_binding_mismatch", func(i *index) { i.Edges[0].DeploymentID = "warehouse" }},
		{"wrong agent", "index_binding_mismatch", func(i *index) { i.Edges[0].AgentID = "case-analyst" }},
		{"wrong binding", "index_binding_mismatch", func(i *index) { i.Edges[0].BindingID = "warehouse-boundary" }},
		{"extra task", "index_binding_mismatch", func(i *index) { i.Edges[0].TaskID = "foreign-task" }},
		{"missing unchanged edge", "index_edge_missing", func(i *index) {
			i.Edges = slices.DeleteFunc(i.Edges, func(p posting) bool { return p.TaskID == "warehouse-read" && p.Part == "tool" })
		}},
		{"same verdict, wrong amount", "index_mismatch", func(i *index) {
			for k, p := range i.Edges {
				if p.TaskID == "warehouse-authorize" && p.Part == "policy" {
					i.Edges[k].Units = 750
				}
			}
		}},
		{"extra affected", "computation_disagreement", func(i *index) {
			for k, p := range i.Edges {
				if p.TaskID == "warehouse-read" && p.Part == "policy" {
					i.Edges[k].Units = 900
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := readInput(t, "default")
			var idx index
			if err := json.Unmarshal(in.Index, &idx); err != nil {
				t.Fatal(err)
			}
			tc.edit(&idx)
			var err error
			in.Index, err = idx.encode()
			if err != nil {
				t.Fatal(err)
			}
			r := evaluate(t, render(t, in))
			if r.Method != "full" || !slices.Contains(r.FallbackReasons, tc.why) || r.Summary.Affected != 5 ||
				r.Summary.MissedAfter != 0 || r.Summary.ExtraAfter != 0 || r.Summary.CriticalMissedAfter != 0 || r.Coverage != "complete" {
				t.Fatal(r.Summary, r.FallbackReasons)
			}
			if tc.name == "extra affected" {
				row := find(t, r, "warehouse-read")
				if !row.Incremental || row.Full || row.Affected || r.Summary.ExtraBefore != 1 {
					t.Fatal(row)
				}
			}
		})
	}
}

// The incremental path uses sorted permit membership and an open/closed
// interval. The reference path evaluates the task decision from each side.
func TestChangeImpactDifferentialPolicy(t *testing.T) {
	rng := rand.New(rand.NewPCG(197, 104))
	actions := []string{"authorize", "deliver", "guidance", "read"}
	for n := 0; n < 512; n++ {
		setting := func() *Setting {
			s := &Setting{AllowedActions: []string{}, ApprovalAbove: rng.IntN(1000), ModelRevision: "first"}
			if rng.IntN(2) == 0 {
				s.ModelRevision = "second"
			}
			for _, a := range actions {
				if rng.IntN(2) == 0 {
					s.AllowedActions = append(s.AllowedActions, a)
				}
			}
			return s
		}
		a, b := setting(), setting()
		c := &context{review: Review{DeploymentID: "dep"}, deployment: Deployment{Baseline: a, Candidate: b, Previous: a}}
		for _, amount := range []int{0, 1, a.ApprovalAbove, a.ApprovalAbove + 1, b.ApprovalAbove, b.ApprovalAbove + 1, 1000} {
			task := &Task{TaskID: "task"}
			m := Route{TaskID: "task", Action: actions[rng.IntN(len(actions))], Units: amount}
			m.DeploymentID = "dep"
			bins := postings{lane{"dep", "policy"}: {edge(m, "policy")}}
			if rng.IntN(2) == 0 {
				m.ModelID = "model"
				bins[lane{"dep", "model"}] = []posting{edge(m, "model")}
			}
			bins.affected(c, map[string]*Task{"task": task})
			full := replay(m, a, b, false)
			if !slices.Equal(unique(task.IncrementalReasons), full) {
				t.Fatalf("trial %d units %d indexed %v full %v", n, amount, task.IncrementalReasons, full)
			}
		}
	}
}

func TestChangeImpactMultipleChangesOnOneTask(t *testing.T) {
	in := readInput(t, "default")
	in.Deployments[0].Candidate.AllowedActions = []string{"deliver", "guidance"}
	in.Deployments[0].Candidate.ModelRevision = "new-model"
	in.Routes[0].Execution = "model"
	in.Routes[0].ModelID = in.Deployments[0].Read.ModelID
	var err error
	in.Index, err = BuildIndex(render(t, in))
	if err != nil {
		t.Fatal(err)
	}
	r := evaluate(t, render(t, in))
	v := find(t, r, "support-read")
	if !slices.Equal(v.Reasons, []string{"model.revision", "policy.action", "tool.contract"}) ||
		!slices.Equal(v.IncrementalReasons, v.FullReasons) || r.Summary.Affected != 7 || r.Summary.Differences != 0 || r.Summary.FullVisited != 8 {
		t.Fatal(v, r.Summary)
	}
}
