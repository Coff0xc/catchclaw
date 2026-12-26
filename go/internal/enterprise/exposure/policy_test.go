package exposure_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

func matrixOf(t *testing.T, p pilot, prior *exposure.Matrix, adapter exposure.PolicyDecider) exposure.Matrix {
	t.Helper()
	snapshot, err := inventory.At(p.query, p.policy.Sources, p.batches)
	if err != nil {
		t.Fatal(err)
	}
	m, err := exposure.BuildMatrix(t.Context(), snapshot, p.assess(t, nil), prior, adapter)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

type offlineDecision func(context.Context, exposure.PolicyRequest) (exposure.PolicyResult, error)

func (f offlineDecision) Decide(ctx context.Context, q exposure.PolicyRequest) (exposure.PolicyResult, error) {
	return f(ctx, q)
}

func TestLocalPolicyThreeValuedContract(t *testing.T) {
	required, unconditional := true, false
	p := crm(t)
	q := exposure.PolicyRequest{TenantID: p.query.TenantID, Region: p.query.Region, Scope: p.query.Scope,
		At: p.query.At, DeploymentID: "aftersales-01", DeploymentKey: "key", Resource: "crm:account", Operation: "update",
		Table: p.assess(t, nil).Effective}
	adapter := exposure.LocalPolicy{}
	for _, tc := range []struct {
		grant         string
		condition     *bool
		context, want string
	}{
		{"absent", nil, "approved", "deny"},
		{"absent", &required, "approved", "unknown"},
		{"present", nil, "approved", "unknown"},
		{"present", &required, "approved", "allow"},
		{"present", &required, "unapproved", "deny"},
		{"present", &required, "missing", "unknown"},
		{"present", &required, "invalid", "unknown"},
		{"present", &unconditional, "missing", "allow"},
		{"", &required, "approved", "unknown"},
	} {
		q.Grant, q.RequiresApproval, q.Context = tc.grant, tc.condition, tc.context
		got, err := adapter.Decide(t.Context(), q)
		if err != nil || got.Decision != tc.want || got.Reason == "" {
			t.Fatal(tc, got, err)
		}
	}
	q.Grant, q.Context, q.RequiresApproval = "present", "approved", &required
	for _, mutate := range []func(*exposure.PolicyRequest){
		func(q *exposure.PolicyRequest) { q.Resource = "crm:*" },
		func(q *exposure.PolicyRequest) { q.DeploymentKey = "" },
		func(q *exposure.PolicyRequest) { q.Table.SourceRevision = "" },
		func(q *exposure.PolicyRequest) { q.Table.RunID = "" },
		func(q *exposure.PolicyRequest) { q.Table.State = "partial" },
	} {
		changed := q
		mutate(&changed)
		if got, _ := adapter.Decide(t.Context(), changed); got.Decision != "unknown" {
			t.Fatal(got)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := adapter.Decide(ctx, q); !errors.Is(err, context.Canceled) || got.Decision != "unknown" {
		t.Fatal(got, err)
	}
}

func TestMatrixReplaceableDecisionPort(t *testing.T) {
	p := crm(t)
	var checks int
	adapter := offlineDecision(func(_ context.Context, q exposure.PolicyRequest) (exposure.PolicyResult, error) {
		checks++
		if q.Table.SourceRevision != "r17" || q.Table.SourceID == "" || q.Table.RunID == "" || q.DeploymentKey == "" ||
			q.TenantID != p.query.TenantID || q.Region != p.query.Region || q.Scope != p.query.Scope || !q.At.Equal(p.query.At) ||
			q.Resource != "crm:account" || q.Context == "missing" && q.DeploymentID == "aftersales-01" && q.Operation == "update" {
			t.Fatal(q)
		}
		if q.Table.Schema == ingest.TasksSchema {
			return exposure.PolicyResult{Decision: "allow", Reason: "reference_policy"}, nil
		}
		switch q.Context {
		case "approved":
			return exposure.PolicyResult{Decision: "deny", Reason: "reference_policy"}, nil
		case "unapproved":
			return exposure.PolicyResult{Decision: "allow", Reason: "reference_policy"}, errors.New("adapter unavailable")
		default:
			return exposure.PolicyResult{Decision: "invalid", Reason: "reference_policy"}, nil
		}
	})
	m := matrixOf(t, p, nil, adapter)
	want := exposure.MatrixSummary{Total: 18, Denied: 6, Unknown: 12, RequiredMissing: 6}
	if checks != 34 || m.Summary != want {
		t.Fatal(m.Summary, checks)
	}
	for _, row := range m.Rows {
		if row.Context != "approved" && row.Effective.Decision != "unknown" {
			t.Fatal(row)
		}
	}
}

func TestMatrixMissingEvidenceRetainsActions(t *testing.T) {
	initial := matrixOf(t, crm(t), nil, nil)
	for _, name := range []string{"missing_tasks", "partial_permissions", "missing_condition", "wildcard", "removed", "narrower"} {
		t.Run(name, func(t *testing.T) {
			p := crm(t)
			switch name {
			case "missing_tasks":
				p.batches = slices.Delete(p.batches, 1, 2)
			case "partial_permissions":
				p.batches[2].Run.Completeness = "partial"
			default:
				p.batches[2] = p.importWith(t, "effective-permissions", "permissions.json", func(x map[string]any) {
					rows := x["records"].([]any)
					for i, r := range rows {
						record := r.(map[string]any)
						if record["deployment_id"] != "aftersales-01" {
							continue
						}
						if name == "narrower" && record["operation"] == "read" {
							record["approval_required"] = true
						}
						if record["operation"] != "update" {
							continue
						}
						switch name {
						case "missing_condition":
							delete(record, "approval_required")
						case "wildcard":
							record["resource"] = "crm:*"
						case "removed":
							x["records"] = slices.Delete(rows, i, i+1)
						}
					}
				})
			}
			got := matrixOf(t, p, &initial, nil)
			if got.Summary.Total != 18 {
				t.Fatal(got.Summary)
			}
			switch name {
			case "missing_tasks", "partial_permissions":
				if got.Summary.Unknown != 18 || got.Summary.Excessive != 0 || got.Summary.RequiredMissing != 0 {
					t.Fatal(got.Summary)
				}
			case "removed", "narrower":
				if got.Summary.RequiredMissing != 1 || got.Summary.Excessive != 2 {
					t.Fatal(got.Summary)
				}
			default:
				for _, row := range got.Rows {
					if row.DeploymentID == "aftersales-01" && row.Operation == "update" && row.Effective.Decision != "unknown" {
						t.Fatal(row)
					}
				}
				if name == "wildcard" && len(got.Unresolved) != 1 {
					t.Fatal(got.Unresolved)
				}
			}
		})
	}
}

func TestMatrixRejectsScopeDriftAndUnknownInventory(t *testing.T) {
	p := crm(t)
	initial := matrixOf(t, p, nil, nil)
	directory, err := inventory.At(p.query, p.policy.Sources, p.batches)
	if err != nil {
		t.Fatal(err)
	}
	current := p.assess(t, nil)
	for _, mutate := range []func(*exposure.Matrix){
		func(m *exposure.Matrix) { m.Region = "other" },
		func(m *exposure.Matrix) { m.At = m.At.Add(time.Second) },
	} {
		prior := initial
		mutate(&prior)
		if _, err := exposure.BuildMatrix(t.Context(), directory, current, &prior, nil); err == nil {
			t.Fatal("prior action scope or time drift")
		}
	}
	directory.Coverage[0].State = "delta"
	gap, err := exposure.BuildMatrix(t.Context(), directory, current, &initial, nil)
	if err != nil || gap.Summary.Unknown != 18 {
		t.Fatal(gap.Summary, err)
	}
	current.TenantID = "other"
	if _, err := exposure.BuildMatrix(t.Context(), directory, current, nil, nil); err == nil {
		t.Fatal("foreign scope accepted")
	}
}
