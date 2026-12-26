package remediation_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// Replace a native full export before normalization. No expected decision is
// supplied to the kernel and the archived proposal stays unchanged.
func (x *exercise) replace(t *testing.T, source string, edit func([]map[string]any) []map[string]any) {
	t.Helper()
	for i, b := range x.packets {
		if b.Run.SourceID != source || b.Run.EndedAt == nil || !b.Run.EndedAt.After(x.plan.At) {
			continue
		}
		rows := []map[string]any{}
		for _, o := range b.Observations {
			var fields map[string]any
			if err := json.Unmarshal(o.Facts, &fields); err != nil {
				t.Fatal(err)
			}
			fields["observed_at"], fields["event_id"] = o.ObservedAt, o.ExternalEventID
			rows = append(rows, fields)
		}
		raw := encode(t, map[string]any{
			"schema": b.Run.Format, "tenant_id": b.Run.TenantID, "region": b.Run.Region, "source_id": source, "scope": b.Run.Scope,
			"data_class": "synthetic", "batch_id": b.Run.BatchID + "-changed", "source_revision": "r18", "mode": "full",
			"page": b.Run.Page, "started_at": b.Run.StartedAt, "ended_at": b.Run.EndedAt, "records": edit(rows),
		})
		x.packets = slices.Delete(x.packets, i, i+1)
		x.add(t, raw, *b.Run.EndedAt)
		return
	}
	t.Fatal("missing source")
}

func assertBlocked(t *testing.T, x exercise, state string) {
	t.Helper()
	got := x.check(t)
	if got.State != state || got.Reason == "" || got.BindingChanges != nil ||
		!bytes.Contains(encode(t, got), []byte(`"binding_changes":null`)) {
		t.Fatal(got.State, got.Reason, got.BindingChanges)
	}
}

func TestBindingCheckBlocksNonTargetChanges(t *testing.T) {
	for _, tc := range []struct {
		name, source, field string
		value               any
		state               string
	}{
		{"new owner", "directory", "owner_ref", "team:other", "replan"},
		{"different asset", "directory", "asset_ref", "agent:other", "replan"},
		{"different alias", "directory", "trusted_aliases", []string{"former:alias"}, "replan"},
		{"different release", "directory", "release", "r16", "replan"},
		{"different task", "approved-tasks", "task_id", "another-task", "replan"},
		{"approved use changed", "approved-tasks", "approval_required", false, "replan"},
		{"approval removed", "effective-permissions", "approval_required", false, "replan"},
		{"unknown condition", "effective-permissions", "approval_required", nil, "needs_evidence"},
		{"write lost", "effective-permissions", "", nil, "replan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := example(t, "recovery")
			x.replace(t, tc.source, func(rows []map[string]any) []map[string]any {
				for i, row := range rows {
					if row["deployment_id"] != "aftersales-01" || tc.source != "directory" && row["operation"] != "update" {
						continue
					}
					if tc.field == "" {
						return slices.Delete(rows, i, i+1)
					}
					if tc.value == nil {
						delete(row, tc.field)
					} else {
						row[tc.field] = tc.value
					}
					return rows
				}
				t.Fatal("missing protected deployment")
				return nil
			})
			assertBlocked(t, x, tc.state)
		})
	}
	// A new binding without matching effective permission and a matching
	// permission without a changed binding are both insufficient.
	assertBlocked(t, example(t, "partial_fix"), "replan")
	old := example(t, "recovery")
	old.snapshot.Bindings[0].Binding = "crm:shared-update"
	assertBlocked(t, old, "replan")
}

func TestBindingCheckUnknownIsNeverAnEmptyDiff(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		mutate      func(*exercise)
	}{
		{"partial", "needs_evidence", func(x *exercise) { x.snapshot.Complete = false }},
		{"missing row", "needs_evidence", func(x *exercise) { x.snapshot.Bindings = x.snapshot.Bindings[1:] }},
		{"missing deployment", "needs_evidence", func(x *exercise) {
			x.replace(t, "directory", func(rows []map[string]any) []map[string]any { return rows[1:] })
		}},
		{"missing effective readback", "needs_evidence", func(x *exercise) {
			x.packets = slices.DeleteFunc(x.packets, func(b ingest.Batch) bool { return b.Run.BatchID == "permissions-verify-r18" })
		}},
		{"duplicate observation", "needs_evidence", func(x *exercise) { x.snapshot.Bindings[0].ObservationID = "b-analytics" }},
		{"duplicate deployment", "needs_evidence", func(x *exercise) { x.snapshot.Bindings[0].DeploymentID = "analytics-01" }},
		{"too early", "needs_evidence", func(x *exercise) { x.snapshot.ObservedAt = x.plan.At }},
		{"late arrival", "needs_evidence", func(x *exercise) { x.snapshot.AvailableAt = x.q.At.Add(time.Second) }},
		{"expired", "replan", func(x *exercise) { x.q.At = x.plan.Template.ReviewExpiresAt }},
		{"wrong grant", "replan", func(x *exercise) { x.snapshot.Bindings[0].Binding = "crm:other" }},
		{"wrong deployment", "replan", func(x *exercise) { x.snapshot.Bindings[0].DeploymentID = "other" }},
		{"wrong release", "replan", func(x *exercise) { x.snapshot.Bindings[0].Release = "r16" }},
		{"protected binding changed", "replan", func(x *exercise) { x.snapshot.Bindings[2].Binding = "crm:read-only" }},
		{"wrong binding version", "replan", func(x *exercise) { x.snapshot.EffectiveRevision = "r20" }},
		{"wrong config version", "replan", func(x *exercise) {
			x.snapshot.EffectiveRevision, x.change.EffectiveRevision = "r20", "r20"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := example(t, "recovery")
			tc.mutate(&x)
			assertBlocked(t, x, tc.state)
		})
	}
}

func TestBindingCheckRejectsUntrustedInputs(t *testing.T) {
	for _, mutate := range []func(*exercise){
		func(x *exercise) { x.plan.Alternatives[1].BindingChanges[0].To = "crm:other" },
		func(x *exercise) { x.plan.CaseRevision++ },
		func(x *exercise) { x.plan.Template.Targets[0].Release = "r19" },
		func(x *exercise) { x.change.PlanRef = "not-the-plan" },
		func(x *exercise) { x.change.ExecutedAt = x.plan.At },
		func(x *exercise) { x.change.EffectiveRevision = "r17" },
		func(x *exercise) { x.change.ExecutorRef = "OBSERVER:bindings" },
		func(x *exercise) { x.snapshot.Scope.Environment = "other" },
		func(x *exercise) { x.snapshot.DataClass = "field" },
		func(x *exercise) { x.snapshot.ChangeID = "other" },
		func(x *exercise) { x.snapshot.PlanRef = "another-plan" },
		func(x *exercise) { x.snapshot.Bindings[0].ObservationID = "" },
		func(x *exercise) { x.q.TenantID = "other" },
		func(x *exercise) { x.policy.Sources = x.policy.Sources[:len(x.policy.Sources)-1] },
		func(x *exercise) { x.policy.Sources[len(x.policy.Sources)-1].AuthorityRef = "" },
		func(x *exercise) { x.policy.Sources[len(x.policy.Sources)-1].AuthorityRef = "directory" },
	} {
		x := example(t, "recovery")
		mutate(&x)
		if got, err := x.test(t, encode(t, x.snapshot)); err == nil || got.ID != "" {
			t.Fatal("invalid scope, source, plan or receipt accepted")
		}
	}
	x := example(t, "recovery")
	raw := encode(t, x.snapshot)
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`"binding"`), []byte(`"Binding"`), 1),
		bytes.Replace(raw, []byte(`"binding"`), []byte(`"owner_ref":"other","binding"`), 1),
		bytes.Replace(raw, []byte(`"binding"`), []byte(`"binding":"x","binding"`), 1),
		encode(t, x.plan), encode(t, x.check(t)),
	} {
		if _, err := x.test(t, bad); err == nil {
			t.Fatal("unexpected snapshot fields or a previous result accepted")
		}
	}
}
