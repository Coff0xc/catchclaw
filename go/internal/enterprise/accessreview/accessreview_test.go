package accessreview

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
)

func evaluateScenario(t *testing.T, name string) (Input, Report) {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	var in Input
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	got, err := Evaluate(raw)
	if err != nil || got.Schema != Schema || got.Mode != "synthetic" || !got.ReadOnly || got.Kind != in.Kind {
		t.Fatalf("%s: %v", name, err)
	}
	return in, got
}

func TestOfflineCatalogScenarios(t *testing.T) {
	type check struct {
		nodes, edges, calls, transfers, effects, cycles int
		truncated                                       bool
	}
	var before Input
	for _, tc := range []struct {
		name string
		want check
	}{
		{"default", check{20, 22, 3, 1, 1, 0, false}},
		{"reverse", check{4, 4, 1, 0, 0, 0, false}},
		{"cycle", check{20, 23, 3, 1, 1, 1, false}},
		{"bounded", check{2, 1, 3, 1, 1, 0, true}},
		{"before-revocation", check{20, 22, 3, 1, 1, 0, false}},
		{"revoked", check{18, 20, 3, 1, 1, 0, false}},
		{"before-correction", check{20, 22, 3, 1, 1, 0, false}},
		{"corrected", check{19, 21, 3, 1, 1, 0, false}},
		{"missing-source", check{1, 0, 0, 0, 0, 0, false}},
	} {
		in, report := evaluateScenario(t, tc.name)
		if report.Kind != "catalog" || report.Policy != nil || report.Graph == nil || report.Graph.Scope != report.Scope ||
			!report.At.Equal(report.Graph.At) || !report.KnownAt.Equal(report.Graph.KnownAt) {
			t.Fatal(tc.name)
		}
		g := report.Graph
		s := g.Summary
		if got := (check{s.Nodes, s.Edges, s.Calls, s.Transfers, s.Effects, s.Cycles, s.Truncated}); got != tc.want {
			t.Fatal(tc.name, got, tc.want)
		}
		switch tc.name {
		case "before-revocation", "before-correction":
			before = in
		case "revoked", "corrected":
			if !bytes.Equal(before.Source, in.Source) || !report.At.Equal(before.Query.At) || !report.KnownAt.After(before.Query.KnownAt) {
				t.Fatal("changed source facts in a historical pair")
			}
		case "missing-source":
			if !slices.ContainsFunc(g.Sources, func(s catalog.SourceStatus) bool { return s.ID == "design" && s.State == "incomplete" }) ||
				!slices.ContainsFunc(g.Gaps, func(v catalog.Gap) bool { return v.Reason == "source_incomplete" }) {
				t.Fatal("missing design coverage was hidden")
			}
		}
	}
	if _, err := Scenario("unrecognized"); err == nil {
		t.Fatal("unknown exercise accepted")
	}
	if got, err := Evaluate(Sample()); err != nil || got.Graph.Query.RootID != "support-mcp" {
		t.Fatal(err)
	}
}

func TestOfflineCRMTruthMatrix(t *testing.T) {
	_, report := evaluateScenario(t, "crm")
	current, err := crmreview.Evaluate(crmreview.Sample())
	if err != nil {
		t.Fatal(err)
	}
	live, err := CompareCRM(current)
	if err != nil || report.Kind != "crm" || report.Graph != nil || report.Policy == nil ||
		!reflect.DeepEqual(*report.Policy, live) || !reflect.DeepEqual(live.Sources, current.Sources) || live.Followup != nil {
		t.Fatal("CRM kernel projection and offline replay differ", err)
	}
	// Independent expected cells for the three CRM deployments. The truth
	// table is authored separately from Assess and the policy adapter.
	truth := map[[2]string][3]string{
		{"support-01", "read"}:      {"allow", "allow", "allow"},
		{"analytics-01", "read"}:    {"allow", "allow", "allow"},
		{"aftersales-01", "read"}:   {"allow", "allow", "allow"},
		{"support-01", "update"}:    {"deny", "deny", "deny"},
		{"analytics-01", "update"}:  {"deny", "deny", "deny"},
		{"aftersales-01", "update"}: {"allow", "deny", "unknown"},
	}
	contexts := []string{"approved", "unapproved", "missing"}
	for i, tc := range []struct {
		matrix   exposure.Matrix
		revision string
		summary  exposure.MatrixSummary
	}{
		{live.Baseline, "r17", exposure.MatrixSummary{Total: 18, Allowed: 16, Denied: 1, Unknown: 1, Excessive: 2}},
		{live.Readback, "r18", exposure.MatrixSummary{Total: 18, Allowed: 10, Denied: 7, Unknown: 1}},
	} {
		m := tc.matrix
		if m.Summary != tc.summary || len(m.Rows) != 18 || m.Effective.SourceRevision != tc.revision ||
			m.Approved.State != "complete" || m.Effective.RunID == "" || len(m.InventoryCoverage) == 0 {
			t.Fatal(m.Summary, m.Effective)
		}
		seen := map[[3]string]bool{}
		for _, row := range m.Rows {
			key := [3]string{row.DeploymentID, row.Operation, row.Context}
			want, ok := truth[[2]string{row.DeploymentID, row.Operation}]
			idx := slices.Index(contexts, row.Context)
			if !ok || idx < 0 || seen[key] || row.DeploymentKey == "" || row.AssetID == "" || row.Resource != "crm:account" ||
				row.Approved.Reason == "" || row.Effective.Reason == "" {
				t.Fatal(row)
			}
			seen[key] = true
			effective := want[idx]
			if i == 0 && row.Operation == "update" && row.DeploymentID != "aftersales-01" {
				effective = "allow"
			}
			if row.Approved.Decision != want[idx] || row.Effective.Decision != effective {
				t.Fatal(row, want[idx], effective)
			}
		}
	}
}

func TestCRMCheckpointsDoNotBorrowEvidence(t *testing.T) {
	raw, err := crmreview.Scenario("recurrence")
	if err != nil {
		t.Fatal(err)
	}
	r, err := crmreview.Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	m, err := CompareCRM(r)
	if err != nil || m.Followup == nil || m.Followup.Summary.Total != 18 || m.Followup.Summary.Excessive != 1 ||
		m.Followup.Effective.SourceRevision != "r19" || m.Readback.Summary.Excessive != 0 || m.Baseline.Summary.Excessive != 2 {
		t.Fatal("recurrence lost or leaked into earlier checkpoints", err)
	}
	for i := range r.Sources {
		if r.Sources[i].RunID == r.ReadbackExposure.Effective.RunID {
			r.Sources[i].AvailableAt = r.ReadbackInventory.At.Add(time.Second)
		}
	}
	m, err = CompareCRM(r)
	if err != nil || m.Readback.Summary.Unknown != 18 || m.Readback.Summary.Excessive != 0 || m.Baseline.Summary.Excessive != 2 ||
		m.Readback.Effective.RunID != r.ReadbackExposure.Effective.RunID {
		t.Fatal("late readback treated as certain", err, m.Readback.Summary)
	}
	r.ReadbackInventory.Region = "other-region"
	if _, err := CompareCRM(r); err == nil {
		t.Fatal("accepted a foreign checkpoint")
	}
}

func TestRejectVerdictUploadsAndCrossKindInputs(t *testing.T) {
	cat, projected := evaluateScenario(t, "default")
	crm, _ := evaluateScenario(t, "crm")
	wire := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, mutate := range []func(*Input){
		func(in *Input) { in.Kind = "other" },
		func(in *Input) { in.Mode = "live" },
		func(in *Input) { in.Source = wire(projected.Graph) },
		func(in *Input) { in.Source = crm.Source },
		func(in *Input) { in.Query = nil },
		func(in *Input) { in.Kind, in.Source = "crm", crm.Source },
		func(in *Input) { in.Kind, in.Query = "crm", nil },
	} {
		bad := cat
		mutate(&bad)
		if r, err := Evaluate(wire(bad)); err == nil || !reflect.DeepEqual(r, Report{}) {
			t.Fatal("unsafe input produced a review")
		}
	}
	for _, raw := range [][]byte{
		wire(projected), nil, {0xff}, append(Sample(), '{'),
		bytes.Replace(Sample(), []byte(`"kind"`), []byte(`"Kind"`), 1),
		bytes.Replace(Sample(), []byte(`"kind"`), []byte(`"kind":"catalog","kind"`), 1),
		bytes.Replace(Sample(), []byte(`"mode"`), []byte(`"close_recommended":true,"mode"`), 1),
	} {
		if _, err := Evaluate(raw); err == nil {
			t.Fatal("invalid envelope accepted")
		}
	}
}
