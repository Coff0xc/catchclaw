package crmreview

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ledger"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

// Compare against the original CLI fixture files, not the embedded copy.
// Only this reference test creates an isolated CLI ledger.
func TestOriginalCLIOutputsAndLedger(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "examples", "enterprise", "crm", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	p, err := ingest.ParsePolicy(read("import-policy"))
	if err != nil {
		t.Fatal(err)
	}
	var batches []ingest.Batch
	add := func(id, name string) {
		t.Helper()
		route, err := p.Authorize(id, "eu-demo")
		if err != nil {
			t.Fatal(err)
		}
		// Ingestion wall time must never leak into the review identity.
		b, err := ingest.Normalize(route, read(name), time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		batches = append(batches, b)
	}
	add("directory", "directory")
	add("approved-tasks", "tasks")
	add("effective-permissions", "permissions")
	q := inventory.Query{TenantID: p.TenantID, Region: p.Region, Scope: ingest.Scope{Environment: "prod-sim", Connector: "crm-shared"},
		At: time.Date(2026, 12, 20, 10, 3, 0, 0, time.UTC)}
	scope := risk.ScopeFor(q)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	book, err := ledger.Open(root, scope)
	if err != nil {
		t.Fatal(err)
	}
	state, err := book.Load()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	assess := func() (inventory.Snapshot, exposure.Report) {
		t.Helper()
		catalog, err := inventory.At(q, p.Sources, batches)
		if err != nil {
			t.Fatal(err)
		}
		config, err := exposure.Assess(ctx, catalog, p.Sources, batches, nil)
		if err != nil {
			t.Fatal(err)
		}
		return catalog, config
	}
	record := func(catalog inventory.Snapshot, config exposure.Report) risk.Case {
		t.Helper()
		cases, err := risk.Reconcile(scope, catalog, config, p.CaseOwnerFor(q.Scope), state.Cases)
		if err != nil {
			t.Fatal(err)
		}
		state, err = book.Commit(state, q.At, cases)
		if err != nil || len(state.Cases) != 1 {
			t.Fatalf("reference ledger %v", err)
		}
		return state.Cases[0]
	}
	catalog, config := assess()
	c := record(catalog, config)
	tmpl, err := remediation.ParseTemplate(read("binding-template"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := remediation.Preview(tmpl, c, catalog, config, p.CaseOwnerFor(q.Scope))
	if err != nil {
		t.Fatal(err)
	}
	var change verification.ChangeReceipt
	if err := ingest.DecodeDocument(read("verification/change-receipt"), &change); err != nil {
		t.Fatal(err)
	}
	change.PlanRef = plan.ID
	add("directory", "verification/directory-readback")
	add("approved-tasks", "verification/task-readback")
	add("effective-permissions", "verification/permission-readback")
	add("tool-calls", "verification/tool-probes")
	add("approvals", "verification/approval-probes")
	add("business-outcomes", "verification/business-probes")
	q.At = q.At.Add(6 * time.Minute)
	readback, effective := assess()
	activity, err := verification.Correlate(readback, effective, p.Sources, batches)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verification.EvaluateSnapshot(ctx, plan, change, c, q, p.Sources, batches)
	if err != nil {
		t.Fatal(err)
	}
	state, err = book.RecordVerification(state, verified, p.ReviewerFor(q.Scope))
	if err != nil {
		t.Fatal(err)
	}
	closed := state.Cases[0]
	add("effective-permissions", "verification/permission-drift")
	q.At = q.At.Add(3 * time.Minute)
	latest, drifted := assess()
	latestActivity, err := verification.Correlate(latest, drifted, p.Sources, batches)
	if err != nil {
		t.Fatal(err)
	}
	reopened := record(latest, drifted)
	got := scenarioReport(t, "recurrence")
	if got.Followup == nil {
		t.Fatal("missing follow-up")
	}
	// Compare each serialized native object in full. Some kernel-only fields
	// intentionally do not cross the CLI JSON boundary.
	for _, pair := range []struct {
		name      string
		got, want any
	}{
		{"inventory", got.Inventory, catalog}, {"exposure", got.Exposure, config}, {"baseline", got.Baseline, c},
		{"plan", got.Plan, plan}, {"readback inventory", got.ReadbackInventory, readback}, {"readback exposure", got.ReadbackExposure, effective},
		{"activity", got.Activity, activity}, {"verification", got.Verification, verified}, {"reviewed", got.Reviewed, closed},
		{"latest inventory", got.Followup.Inventory, latest}, {"latest exposure", got.Followup.Exposure, drifted}, {"current", got.Current, reopened},
		{"latest activity", got.Followup.Activity, latestActivity},
	} {
		a, e1 := json.Marshal(pair.got)
		b, e2 := json.Marshal(pair.want)
		if e1 != nil || e2 != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("%s differs from the CLI kernel result", pair.name)
		}
	}
	t.Logf("case %s, plan %s, verification %s, round %d", got.Current.ID, got.Plan.ID, got.Verification.ID, got.Current.RoundNumber())
}
