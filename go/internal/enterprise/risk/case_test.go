package risk_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const withheldResource = "synthetic-raw-resource-do-not-export"

var observed = time.Date(2026, 12, 20, 10, 3, 0, 0, time.UTC)

func scenarios() (risk.Scope, inventory.Snapshot, exposure.Report) {
	scope := risk.Scope{TenantID: "demo-eu", Region: "eu-demo", Environment: "prod-sim", Connector: "crm-shared"}
	local := ingest.Scope{Environment: scope.Environment, Connector: scope.Connector}
	directory := inventory.Snapshot{Schema: inventory.Schema, TenantID: scope.TenantID, Region: scope.Region, Scope: local, At: observed}
	report := exposure.Report{Schema: exposure.Schema, TenantID: scope.TenantID, Region: scope.Region, Scope: local, At: observed,
		Approved:  exposure.TableStatus{State: "complete", RunID: evidence.HashBytes([]byte("tasks"))},
		Effective: exposure.TableStatus{State: "complete", RunID: evidence.HashBytes([]byte("grants"))}}
	approval := true
	for _, id := range []string{"support-01", "analytics-01", "aftersales-01"} {
		key := evidence.HashBytes([]byte(id))
		directory.Deployments = append(directory.Deployments, inventory.Deployment{Key: key, DeploymentID: id, OwnerRef: "team:" + id})
		d := exposure.Decision{DeploymentKey: key, DeploymentID: id, Resource: withheldResource, Operation: "update", State: "excessive",
			Reason: "outside_approved_tasks", ObservationIDs: []string{evidence.HashBytes([]byte("obs-" + id))}}
		if id == "aftersales-01" {
			d.State, d.Reason = "preserved", "approved_operation_preserved"
			d.ApprovedRequiresApproval = &approval
		}
		report.Decisions = append(report.Decisions, d)
	}
	return scope, directory, report
}

func TestGroupSharedCauseAndProtectApprovedDependency(t *testing.T) {
	scope, catalog, report := scenarios()
	cases, err := risk.Reconcile(scope, catalog, report, "team:connectors", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 1 || len(cases[0].Affected) != 2 || len(cases[0].Protected) != 1 || cases[0].Protected[0].DeploymentID != "aftersales-01" ||
		cases[0].OwnerRef != "team:connectors" {
		t.Fatalf("unexpected reuse or business impact: %+v", cases)
	}
	child := cases[0].Affected[0]
	if child.OwnerRef == "" || !evidence.IsHash(child.FindingRef) || len(child.ObservationRefs) != 1 || len(child.SourceRunRefs) != 2 {
		t.Fatalf("missing assignment or source references: %+v", child)
	}
	raw, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(withheldResource)) {
		t.Fatal("case output retained upstream resource text")
	}
	elsewhere := report.Decisions[0]
	elsewhere.Resource = "crm:second-share"
	report.Decisions = append(report.Decisions, elsewhere)
	different, err := risk.Reconcile(scope, catalog, report, "team:connectors", cases)
	if err != nil || len(different) != 2 {
		t.Fatalf("distinct cause merged: %v, %v", different, err)
	}
}

func TestLossOfSourcesAndScopeDoesNotCloseCase(t *testing.T) {
	scope, catalog, report := scenarios()
	cases, err := risk.Reconcile(scope, catalog, report, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := cases[0].ID
	for _, test := range []struct {
		name, reason string
		cut          func(*exposure.Report)
	}{
		{"outage", "effective_permissions_unknown", func(r *exposure.Report) { r.Effective.State = "partial"; r.Decisions = nil }},
		{"scope shrank", "prior_scope_not_observed", func(r *exposure.Report) { r.Decisions = r.Decisions[2:] }},
		{"observed correction", "previous_finding_not_reconfirmed", func(r *exposure.Report) {
			for i := range r.Decisions {
				r.Decisions[i].State = "preserved"
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, nextCatalog, next := scenarios()
			test.cut(&next)
			result, err := risk.Reconcile(scope, nextCatalog, next, "", cases)
			if err != nil {
				t.Fatal(err)
			}
			if len(result) != 1 || result[0].ID != id || result[0].State != "open" || len(result[0].Affected) != 2 || len(result[0].Protected) != 1 {
				t.Fatalf("case lost during reassessment: %+v", result)
			}
			for _, child := range result[0].Affected {
				if child.ReviewReason != test.reason || child.State == "confirmed" || len(child.ObservationRefs) != 1 {
					t.Fatalf("prior evidence or review reason lost: %+v", child)
				}
			}
		})
	}
}
