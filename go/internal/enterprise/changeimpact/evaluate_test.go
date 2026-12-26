package changeimpact

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/toolchange"
)

func render(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func readInput(t *testing.T, name string) Input {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	var in Input
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func evaluate(t *testing.T, raw []byte) Report {
	t.Helper()
	before := bytes.Clone(raw)
	r, err := Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, raw) || r.CanExecute || r.CanClose || !r.SuggestionsOnly || r.Schema != ReportSchema || r.Mode != "synthetic" {
		t.Fatal("evaluation modified evidence or escaped the synthetic review boundary")
	}
	return r
}

func find(t *testing.T, r Report, id string) Task {
	t.Helper()
	for _, row := range r.Tasks {
		if row.TaskID == id {
			return row
		}
	}
	t.Fatalf("task %q missing", id)
	return Task{}
}

func names(r Report, keep func(Task) bool) string {
	var out []string
	for _, t := range r.Tasks {
		if keep(t) {
			out = append(out, t.TaskID)
		}
	}
	return strings.Join(out, " ")
}

func TestChangeImpactScenarios(t *testing.T) {
	const tool = "support-authorize support-read"
	const policy = "warehouse-authorize"
	const model = "warehouse-deliver warehouse-guidance"
	const warehouse = policy + " " + model
	const all = tool + " " + warehouse
	const noCorrection = tool + " " + model
	for _, tc := range []struct {
		name, want, why                                                            string
		enter, left, unknown, diff, critical, before, beforeCrit, after, afterCrit int
	}{
		{"default", all, "", 4, 2, 0, 0, 3, 0, 0, 0, 0},
		{"tool", tool, "", 2, 3, 0, 0, 1, 0, 0, 0, 0},
		{"model", model, "", 2, 3, 0, 0, 1, 0, 0, 0, 0},
		{"policy", policy, "", 0, 2, 0, 0, 1, 0, 0, 0, 0},
		{"semantic-noop", "", "", 0, 3, 0, 0, 0, 0, 0, 0, 0},
		{"missing-edge", all, "index_edge_missing", 4, 2, 0, 1, 3, 1, 1, 0, 0},
		{"damaged-index", all, "index_damaged", 4, 2, 0, 0, 3, 5, 3, 0, 0},
		{"stale-index", all, "index_stale", 4, 2, 0, 0, 3, 5, 3, 0, 0},
		{"disagreement", all, "computation_disagreement", 4, 2, 0, 1, 3, 1, 1, 0, 0},
		{"missing-primary-edge", warehouse, "tool.missing_edges", 2, 0, 4, 0, 3, 5, 3, 2, 1},
		{"before-correction", noCorrection, "route_binding_mismatch", 4, 2, 1, 0, 3, 5, 3, 1, 1},
		{"corrected", all, "binding_correction", 4, 2, 0, 0, 3, 0, 0, 0, 0},
		{"before-revocation", all, "", 4, 2, 0, 0, 3, 0, 0, 0, 0},
		{"revoked", warehouse, "grant_inactive", 2, 0, 4, 0, 3, 5, 3, 2, 1},
		{"scope-loss", warehouse, "grant_binding_mismatch", 2, 0, 4, 0, 3, 5, 3, 2, 1},
		{"missing-fact", tool, "setting_missing", 2, 2, 4, 0, 3, 5, 3, 3, 2},
		{"retry", all, "", 4, 2, 0, 0, 3, 0, 0, 0, 0},
		{"legacy", tool, "index_missing", 2, 3, 0, 0, 1, 2, 1, 0, 0},
		{"rollback", all, "index_missing", 4, 2, 0, 0, 3, 5, 3, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := Scenario(tc.name)
			if err != nil {
				t.Fatal(err)
			}
			r := evaluate(t, raw)
			s := r.Summary
			if !bytes.Equal(render(t, r), render(t, evaluate(t, raw))) {
				t.Fatal("non-deterministic replay")
			}
			if r.OracleID == "" || len(r.Tasks) != 8 || s.Tasks != 8 || s.Deployments != 2 ||
				s.Affected != len(strings.Fields(tc.want)) || s.Expected != s.Affected+tc.after || s.CriticalExpected != tc.critical ||
				s.MissedBefore != tc.before || s.CriticalMissedBefore != tc.beforeCrit || s.MissedAfter != tc.after || s.CriticalMissedAfter != tc.afterCrit ||
				s.Differences != tc.diff || s.ExtraBefore != 0 || s.ExtraAfter != 0 || s.Entered != tc.enter || s.Left != tc.left || s.Unknown != tc.unknown {
				t.Fatalf("unexpected totals %+v, %s %v", s, r.OracleID, r.Gaps)
			}
			if (r.Method == "full") != (tc.why != "") || tc.why != "" && !slices.Contains(r.FallbackReasons, tc.why) ||
				(r.Coverage == "complete") != (tc.unknown == 0) || (len(r.Gaps) == 0) != (tc.unknown == 0) {
				t.Fatalf("wrong method or coverage %s %s %v %v", r.Method, r.Coverage, r.FallbackReasons, r.Gaps)
			}
			if got := names(r, func(v Task) bool { return v.Affected }); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
			for _, v := range r.Tasks {
				if v.Expected == nil || v.Critical == nil || v.ExpectedAuthorized == nil || *v.ExpectedAuthorized != v.Authorized ||
					v.Full != v.Affected || !slices.Equal(v.Reasons, v.FullReasons) ||
					v.Status == "unverified" && (v.Transition != "unknown" || len(v.Gaps) == 0 || v.Affected || len(v.Evidence) > 0) ||
					v.Affected && (v.Status != "review" || len(v.Reasons) == 0 || len(v.Evidence) == 0 || !v.Authorized) {
					t.Fatalf("inconsistent task %+v", v)
				}
			}
			t.Logf("affected=%d unknown=%d missed=%d(%d critical) -> %d(%d critical) %s %v",
				s.Affected, s.Unknown, s.MissedBefore, s.CriticalMissedBefore, s.MissedAfter, s.CriticalMissedAfter, r.Method, r.FallbackReasons)
		})
	}
}

func TestChangeImpactTransitionsAndCriticalLabels(t *testing.T) {
	r := evaluate(t, Sample())
	if r.Summary.Agents != 2 || !r.IncrementalAvailable || r.Method != "incremental" ||
		!slices.Equal(r.Deployments[0].Changes, []string{"tool.input"}) || !slices.Equal(r.Deployments[1].Changes, []string{"model.revision", "policy.approval"}) ||
		r.Deployments[0].Name != r.Deployments[1].Name || r.Deployments[0].BindingID == r.Deployments[1].BindingID || r.Deployments[0].AgentID == r.Deployments[1].AgentID {
		t.Fatal(r.Deployments)
	}
	for _, row := range []struct {
		id, transition, old, now string
		critical                 bool
	}{
		{"support-authorize", "entered", "", "tool.contract", true},
		{"support-deliver", "left", "model.revision", "", false},
		{"support-guidance", "left", "model.revision", "", false},
		{"support-read", "entered", "", "tool.contract", false},
		{"warehouse-authorize", "retained", "policy.approval", "policy.approval", true},
		{"warehouse-deliver", "entered", "", "model.revision", true},
		{"warehouse-guidance", "entered", "", "model.revision", false},
		{"warehouse-read", "unchanged", "", "", false},
	} {
		v := find(t, r, row.id)
		if v.Transition != row.transition || *v.Critical != row.critical || strings.Join(v.Reasons, ",") != row.now || strings.Join(v.PreviousReasons, ",") != row.old ||
			v.Previous != (row.old != "") || v.Affected != *v.Expected || v.Incremental != v.Full || len(v.Evidence) < 9 {
			t.Fatalf("unexpected transition %+v", v)
		}
	}
	for scenario, id := range map[string]string{"disagreement": "warehouse-authorize", "missing-edge": "warehouse-deliver"} {
		raw, err := Scenario(scenario)
		if err != nil {
			t.Fatal(err)
		}
		row := find(t, evaluate(t, raw), id)
		if row.Incremental || !row.Full || !*row.Critical || !*row.Expected || len(row.IncrementalReasons) > 0 {
			t.Fatal(row)
		}
	}
}

func TestChangeImpactReplayAndRollback(t *testing.T) {
	a := evaluate(t, Sample())
	for _, variant := range []string{"default", "retry"} {
		in := readInput(t, variant)
		slices.Reverse(in.Deployments)
		slices.Reverse(in.Tools.Deployments)
		slices.Reverse(in.Assets.Batches)
		slices.Reverse(in.Routes)
		slices.Reverse(in.Deployments[0].Candidate.AllowedActions)
		if !reflect.DeepEqual(evaluate(t, render(t, in)), a) {
			t.Fatalf("reorder or retry changed %s", variant)
		}
	}
	in := readInput(t, "rollback")
	tools := render(t, in.Tools)
	assets := render(t, in.Assets)
	oldTool, err := toolchange.Evaluate(tools)
	if err != nil {
		t.Fatal(err)
	}
	oldCatalog, err := catalog.Evaluate(assets)
	if err != nil {
		t.Fatal(err)
	}
	b := evaluate(t, render(t, in))
	if b.IncrementalAvailable || b.Method != "full" || b.PrimaryDigest != a.PrimaryDigest {
		t.Fatal(b.Summary)
	}
	for _, row := range b.Tasks {
		original := find(t, a, row.TaskID)
		if row.Affected != original.Affected || row.Transition != original.Transition || !slices.Equal(row.Evidence, original.Evidence) || !slices.Equal(row.Reasons, original.Reasons) {
			t.Fatal("full-only rollback changed the review", row)
		}
	}
	in.Index, err = BuildIndex(render(t, in))
	if err != nil || !reflect.DeepEqual(a, evaluate(t, render(t, in))) {
		t.Fatal("rebuild changed the report", err)
	}
	againTool, err := toolchange.Evaluate(render(t, in.Tools))
	if err != nil || !reflect.DeepEqual(againTool, oldTool) {
		t.Fatal("tool export changed")
	}
	againCatalog, err := catalog.Evaluate(render(t, in.Assets))
	if err != nil || !reflect.DeepEqual(againCatalog, oldCatalog) {
		t.Fatal("inventory export changed")
	}
}
