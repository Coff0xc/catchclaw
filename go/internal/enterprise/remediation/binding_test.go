package remediation_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type exercise struct {
	plan     remediation.Plan
	baseline risk.Case
	q        inventory.Query
	policy   ingest.Policy
	packets  []ingest.Batch
	change   remediation.ChangeAnchor
	snapshot remediation.BindingSnapshot
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (x *exercise) add(t *testing.T, raw []byte, available time.Time) {
	t.Helper()
	var h struct {
		SourceID string `json:"source_id"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	route, err := x.policy.Authorize(h.SourceID, x.q.Region)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ingest.Normalize(route, raw, available)
	if err != nil {
		t.Fatal(err)
	}
	x.packets = append(x.packets, b)
}

func example(t *testing.T, scenario string) exercise {
	t.Helper()
	raw, err := crmreview.Scenario(scenario)
	if err != nil {
		t.Fatal(err)
	}
	var in crmreview.Input
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	r, err := crmreview.Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	var policy ingest.Policy
	if err := json.Unmarshal(in.Policy, &policy); err != nil {
		t.Fatal(err)
	}
	policy.Sources = append(policy.Sources, ingest.Source{ID: "crm-bindings", Schema: remediation.BindingSnapshotSchema,
		Scope: r.Inventory.Scope, AuthorityRef: "observer:bindings"})
	x := exercise{
		plan: r.Plan, baseline: r.Baseline, policy: policy,
		q: inventory.Query{TenantID: r.TenantID, Region: r.Region, Scope: r.Inventory.Scope, At: in.VerifyAt},
		change: remediation.ChangeAnchor{PlanRef: in.Change.PlanRef, ChangeID: in.Change.ChangeID,
			ExecutedAt: in.Change.ExecutedAt, EffectiveRevision: in.Change.EffectiveRevision, ExecutorRef: in.Change.ExecutorRef},
		snapshot: remediation.BindingSnapshot{
			Schema: remediation.BindingSnapshotSchema, DataClass: "synthetic", Scope: in.Scope, SourceID: "crm-bindings",
			BatchID: "crm-bindings-r18", PlanRef: in.Change.PlanRef, ChangeID: in.Change.ChangeID, EffectiveRevision: "r18", Complete: true,
			ObservedAt: in.Change.ExecutedAt.Add(30 * time.Second), AvailableAt: in.Change.ExecutedAt.Add(time.Minute),
			Bindings: []remediation.ObservedBinding{
				{DeploymentID: "support-01", Release: "r17", Binding: "crm:read-only", ObservationID: "b-support"},
				{DeploymentID: "analytics-01", Release: "r17", Binding: "crm:read-only", ObservationID: "b-analytics"},
				{DeploymentID: "aftersales-01", Release: "r17", Binding: "crm:shared-update", ObservationID: "b-aftersales"},
			},
		},
	}
	for _, b := range in.Exports {
		x.add(t, b.Document, b.AvailableAt)
	}
	return x
}

func (x exercise) test(t *testing.T, raw []byte) (remediation.BindingCheck, error) {
	t.Helper()
	return remediation.CheckBindings(t.Context(), x.plan, x.baseline, x.q, x.policy, x.packets, x.change, raw)
}

func (x exercise) check(t *testing.T) remediation.BindingCheck {
	t.Helper()
	r, err := x.test(t, encode(t, x.snapshot))
	if err != nil {
		t.Fatal(err)
	}
	if r.Schema != remediation.BindingCheckSchema || !r.ReadOnly || r.Mode != "synthetic" || r.PlanRef != x.plan.ID ||
		!slices.Equal(r.AllowedFields, []string{"binding"}) || !evidence.IsHash(r.BindingDigest) {
		t.Fatal(r)
	}
	id := r.ID
	r.ID = ""
	if digest, err := evidence.HashValue(r); err != nil || digest != id {
		t.Fatal("invalid content reference", err)
	}
	r.ID = id
	return r
}

func TestBindingCheckCompletePartialAndRollback(t *testing.T) {
	x := example(t, "recovery")
	plan := encode(t, x.plan)
	done := x.check(t)
	if done.State != "satisfied" || done.BindingChanges == nil || len(done.BindingChanges) != 0 || len(done.Results) != 3 ||
		!bytes.Contains(encode(t, done), []byte(`"binding_changes":[]`)) || done.ExpectedRevision != "r18" || done.BaselineRevision != "r17" {
		t.Fatal(done)
	}
	for _, row := range done.Results {
		if len(row.Evidence) < 4 || row.Observed != row.Expected || row.DeploymentID == "aftersales-01" && row.State != "protected" {
			t.Fatal(row)
		}
	}
	slices.Reverse(x.packets)
	if replay := x.check(t); !reflect.DeepEqual(replay, done) || !bytes.Equal(plan, encode(t, x.plan)) {
		t.Fatal("reordered source packets changed the comparison or original plan")
	}

	partial := example(t, "partial_fix")
	partial.snapshot.Bindings[1].Binding = "crm:shared-update"
	one := partial.check(t)
	if one.State != "remaining" || len(one.BindingChanges) != 1 || one.BindingChanges[0] != partial.plan.Alternatives[1].BindingChanges[0] ||
		one.BindingChanges[0].DeploymentID != "analytics-01" {
		t.Fatal(one)
	}

	// Preserve the r18 evidence. A second full readback at r19 reports the
	// original grants and both original binding references after rollback.
	var source crmreview.Input
	if err := json.Unmarshal(crmreview.Sample(), &source); err != nil {
		t.Fatal(err)
	}
	for _, b := range source.Exports {
		if b.AvailableAt.After(source.BaselineAt) {
			continue
		}
		replaced := strings.NewReplacer("r17", "r19", "10:00:", "10:10:", "10:01:", "10:11:").Replace(string(b.Document))
		replaced = strings.ReplaceAll(replaced, `"release": "r19"`, `"release": "r17"`)
		replaced = strings.ReplaceAll(replaced, `"release":"r19"`, `"release":"r17"`)
		x.add(t, []byte(replaced), x.q.At.Add(2*time.Minute))
	}
	x.q.At = x.q.At.Add(3 * time.Minute)
	x.change.ChangeID, x.change.EffectiveRevision = "rollback", "r19"
	x.change.ExecutedAt = x.q.At.Add(-2 * time.Minute)
	x.snapshot.ChangeID, x.snapshot.EffectiveRevision, x.snapshot.BatchID = "rollback", "r19", "crm-bindings-r19"
	x.snapshot.ObservedAt, x.snapshot.AvailableAt = x.change.ExecutedAt.Add(30*time.Second), x.change.ExecutedAt.Add(time.Minute)
	for i := range x.snapshot.Bindings {
		x.snapshot.Bindings[i].Binding = "crm:shared-update"
	}
	again := x.check(t)
	if again.State != "remaining" || !slices.Equal(again.BindingChanges, x.plan.Alternatives[1].BindingChanges) ||
		again.ExpectedRevision != "r19" || again.ID == done.ID {
		t.Fatal(again)
	}
}
