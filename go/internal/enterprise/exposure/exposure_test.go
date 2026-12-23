package exposure_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type pilot struct {
	policy  ingest.Policy
	query   inventory.Query
	batches []ingest.Batch
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "examples", "enterprise", "crm", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func crm(t *testing.T) pilot {
	t.Helper()
	policy, err := ingest.ParsePolicy(fixture(t, "import-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	cutoff := time.Date(2026, 12, 20, 10, 3, 0, 0, time.UTC)
	p := pilot{policy: policy, query: inventory.Query{TenantID: policy.TenantID, Region: policy.Region, Scope: policy.Sources[0].Scope, At: cutoff}}
	for _, entry := range []struct{ file, source string }{{"directory.json", "directory"}, {"tasks.json", "approved-tasks"}, {"permissions.json", "effective-permissions"}} {
		p.batches = append(p.batches, p.importWith(t, entry.source, entry.file, nil))
	}
	return p
}

func (p pilot) importWith(t *testing.T, source, name string, mutate func(map[string]any)) ingest.Batch {
	t.Helper()
	raw := fixture(t, name)
	if mutate != nil {
		var object map[string]any
		if err := json.Unmarshal(raw, &object); err != nil {
			t.Fatal(err)
		}
		mutate(object)
		var err error
		raw, err = json.Marshal(object)
		if err != nil {
			t.Fatal(err)
		}
	}
	route, err := p.policy.Authorize(source, p.policy.Region)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ingest.Normalize(route, raw, p.query.At)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (p pilot) assess(t *testing.T, m exposure.ConditionMatcher) exposure.Report {
	t.Helper()
	snapshot, err := inventory.At(p.query, p.policy.Sources, p.batches)
	if err != nil {
		t.Fatal(err)
	}
	report, err := exposure.Assess(t.Context(), snapshot, p.policy.Sources, p.batches, m)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func find(t *testing.T, r exposure.Report, id, operation string) exposure.Decision {
	t.Helper()
	for _, d := range r.Decisions {
		if d.DeploymentID == id && d.Operation == operation {
			return d
		}
	}
	t.Fatalf("no decision for %s / %s: %+v", id, operation, r)
	return exposure.Decision{}
}

func TestCRMDetectsOnlyTwoExcessiveGrants(t *testing.T) {
	report := crm(t).assess(t, nil)
	var excess []string
	for _, d := range report.Decisions {
		switch d.State {
		case "excessive":
			if d.Operation != "update" || d.Reason != "outside_approved_tasks" || len(d.ObservationIDs) == 0 {
				t.Fatalf("incorrect excessive decision: %+v", d)
			}
			excess = append(excess, d.DeploymentID)
		case "preserved":
		default:
			t.Fatalf("unexpected result: %+v", d)
		}
	}
	slices.Sort(excess)
	if !slices.Equal(excess, []string{"analytics-01", "support-01"}) {
		t.Fatalf("unexpected excessive writes: %v", excess)
	}
	validateReport(t, report)
	kept := find(t, report, "aftersales-01", "update")
	if kept.State != "preserved" || kept.ApprovedRequiresApproval == nil || !*kept.ApprovedRequiresApproval ||
		kept.EffectiveRequiresApproval == nil || !*kept.EffectiveRequiresApproval || len(kept.ApprovedTasks) != 1 {
		t.Fatalf("lost approved after-sales workflow: %+v", kept)
	}
}

func TestIncompleteCoverageNeverCreatesAnExcessOrGapDecision(t *testing.T) {
	for _, mode := range []string{"missing_tasks", "partial_permissions"} {
		t.Run(mode, func(t *testing.T) {
			p := crm(t)
			if mode == "missing_tasks" {
				p.batches = append(p.batches[:1], p.batches[2:]...)
			} else {
				p.batches = append(p.batches, p.importWith(t, "effective-permissions", "permissions.json", func(x map[string]any) {
					x["batch_id"] = "next-page"
					x["ended_at"] = "2026-12-20T10:02:00Z"
					x["page"] = map[string]any{"number": 1, "total": 2}
				}))
			}
			report := p.assess(t, nil)
			for _, d := range report.Decisions {
				if d.State != "unknown" {
					t.Fatalf("incomplete tables produced a confirmed result: %+v", d)
				}
			}
			if len(report.Decisions) != 3 {
				t.Fatalf("expected a coverage gap per deployment: %+v", report)
			}
		})
	}
}

func TestConditionsAndMissingRequiredPermission(t *testing.T) {
	for _, test := range []struct{ mode, want, reason string }{
		{"unconditional", "excessive", "effective_condition_broader"},
		{"condition_missing", "unknown", "authorization_condition_unknown"},
		{"operation_missing", "required_missing", "required_operation_absent"},
	} {
		t.Run(test.mode, func(t *testing.T) {
			p := crm(t)
			p.batches[2] = p.importWith(t, "effective-permissions", "permissions.json", func(x map[string]any) {
				rows := x["records"].([]any)
				for i, row := range rows {
					record := row.(map[string]any)
					if record["deployment_id"] != "aftersales-01" || record["operation"] != "update" {
						continue
					}
					switch test.mode {
					case "unconditional":
						record["approval_required"] = false
					case "condition_missing":
						delete(record, "approval_required")
					case "operation_missing":
						x["records"] = slices.Delete(rows, i, i+1)
					}
					break
				}
			})
			result := find(t, p.assess(t, nil), "aftersales-01", "update")
			if result.State != test.want || result.Reason != test.reason {
				t.Fatalf("unexpected condition outcome: %+v", result)
			}
		})
	}
}

type unavailable struct{}

func (unavailable) Compare(context.Context, exposure.ConditionCheck) (exposure.Relation, error) {
	return exposure.Uncertain, errors.New("condition source unavailable")
}

func TestUnresolvedDeploymentAndUnavailableConditions(t *testing.T) {
	p := crm(t)
	p.batches[2] = p.importWith(t, "effective-permissions", "permissions.json", func(x map[string]any) {
		x["records"] = append(x["records"].([]any), map[string]any{"event_id": "unregistered", "deployment_id": "unknown-01", "operation": "read", "resource": "crm:account", "observed_at": "2026-12-20T10:00:00Z", "approval_required": false})
	})
	report := p.assess(t, unavailable{})
	if len(report.Unresolved) != 1 || report.Unresolved[0].Reason != "deployment_not_in_directory" {
		t.Fatalf("unregistered reference lost: %+v", report)
	}
	result := find(t, report, "aftersales-01", "update")
	if result.State != "unknown" || result.Reason != "authorization_condition_unavailable" {
		t.Fatalf("made a decision without condition evidence: %+v", result)
	}
}

type offlineSchemaSources struct{}

func (offlineSchemaSources) Load(uri string) (any, error) {
	return nil, fmt.Errorf("schema %q was not registered locally", uri)
}

func validateReport(t *testing.T, report exposure.Report) {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.UseLoader(offlineSchemaSources{})
	c.AssertFormat()
	const base = "https://catchclaw.dev/schemas/"
	const target = "permission-assessment-v1.schema.json"
	for _, name := range []string{"asset-snapshot-v1.schema.json", target} {
		src, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "schemas", name))
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(base+name, parsed); err != nil {
			t.Fatal(err)
		}
	}
	compiled, err := c.Compile(base + target)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := compiled.Validate(obj); err != nil {
		t.Fatal(err)
	}
}

func TestUnsupportedResourcePatternStaysUnknown(t *testing.T) {
	p := crm(t)
	p.batches[2] = p.importWith(t, "effective-permissions", "permissions.json", func(x map[string]any) {
		for _, raw := range x["records"].([]any) {
			record := raw.(map[string]any)
			if record["deployment_id"] == "support-01" && record["operation"] == "update" {
				record["resource"] = "crm:*"
			}
		}
	})
	report := p.assess(t, nil)
	if len(report.Unresolved) != 1 || report.Unresolved[0].Reason != "resource_scope_unmodeled" {
		t.Fatalf("unsupported resource pattern yielded %+v", report)
	}
	result := find(t, report, "support-01", "")
	if result.State != "unknown" {
		t.Fatalf("unsupported scope produced %+v", result)
	}
}

func TestNarrowerConditionalGrantLeavesRequiredGap(t *testing.T) {
	pilot := crm(t)
	pilot.batches[2] = pilot.importWith(t, "effective-permissions", "permissions.json", func(x map[string]any) {
		for _, raw := range x["records"].([]any) {
			record := raw.(map[string]any)
			if record["deployment_id"] == "support-01" && record["operation"] == "read" {
				record["approval_required"] = true
			}
		}
	})
	result := find(t, pilot.assess(t, nil), "support-01", "read")
	if result.State != "required_missing" || result.Reason != "effective_condition_narrower" {
		t.Fatalf("narrower effective scope produced %+v", result)
	}
}
