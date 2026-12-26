package dispatch

import (
	"reflect"
	"testing"
	"time"
)

func TestCurrentReceiptCutoffs(t *testing.T) {
	for _, test := range []struct {
		name   string
		delay  time.Duration
		status string
		reason string
	}{
		{"issue", 0, "waiting", "external_evidence_missing"},
		{"handoff", 5 * time.Minute, "waiting", "external_evidence_missing"},
		{"just before cutoff", 15*time.Minute - time.Nanosecond, "waiting", "external_evidence_missing"},
		{"cutoff", 15 * time.Minute, "expired", "receipt_cutoff"},
		{"after cutoff", 15*time.Minute + time.Nanosecond, "expired", "receipt_cutoff"},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := openEngine(t, "", sample(t))
			first := command(t, e, Command{Action: "change"}, wall)
			original := find(t, first, "unobserved-mcp")
			pending, ok := CurrentExample(first, original.ID, wall)
			if !ok || pending.Receipt == nil || pending.Receipt.TaskID != original.ID {
				t.Fatal("missing original receipt")
			}
			if original.DueAt != wall.Add(5*time.Minute) || original.ExpiresAt != wall.Add(15*time.Minute) {
				t.Fatal("task and receipt deadlines differ from the contract")
			}
			now := wall.Add(test.delay)
			v := tick(t, e, now)
			task := find(t, v, "unobserved-mcp")
			handoff := test.delay >= 5*time.Minute
			if task.Overdue != handoff || (task.Assignee == "on-call") != handoff || task.ID != original.ID ||
				!task.ExpiresAt.Equal(original.ExpiresAt) || v.Coverage.Verified != 4 || v.Coverage.Pending != 1 {
				t.Fatalf("timeout changed the evidence or task: %+v", task)
			}
			w := v.CurrentReceipt(now)
			if w == nil || w.TaskID != task.ID || w.Status != test.status || w.Reason != test.reason {
				t.Fatalf("window %+v", w)
			}
			got, eligible := CurrentExample(v, task.ID, now)
			if test.status == "expired" {
				if eligible {
					t.Fatal("issued a sample at or after its cutoff")
				}
				reject(t, e, pending, now)
				return
			}
			if !eligible || !reflect.DeepEqual(got, pending) {
				t.Fatal("early handoff altered the sample")
			}
			applied := command(t, e, got, now)
			if applied.CurrentReceipt(now).Status != "received" || applied.Coverage.Verified != 5 ||
				applied.Coverage.Pending != 0 || count(applied.Events, "receipt_accepted") != 1 {
				t.Fatal("receipt failed to cover this endpoint")
			}
			if _, ok := CurrentExample(applied, task.ID, now); ok {
				t.Fatal("completed task offered a second sample")
			}
			if retry := command(t, e, got, now); !reflect.DeepEqual(retry, applied) {
				t.Fatal("identical delivery changed the snapshot")
			}
		})
	}
}

func TestCurrentReceiptBusinessRevision(t *testing.T) {
	e := openEngine(t, "", sample(t))
	command(t, e, Command{Action: "change"}, wall)
	repaired := command(t, e, Command{Action: "repair"}, wall.Add(time.Minute))
	follow := command(t, e, Command{Action: "follow"}, wall.Add(2*time.Minute))
	if follow.Coverage.Total != 5 || follow.Coverage.Verified != 3 || follow.Coverage.Pending != 2 || follow.Coverage.Confirmed != 1 || follow.Coverage.Expected != 2 {
		t.Fatalf("follow-up coverage %+v", follow.Coverage)
	}
	source := func(task Task, role string) Request {
		t.Helper()
		for _, r := range task.Requests {
			if r.Role == role {
				return r
			}
		}
		t.Fatalf("missing %s request for %s", role, task.Subject)
		return Request{}
	}
	previous := find(t, repaired, "agent-admin")
	current := find(t, follow, "agent-admin")
	proof, oldRevision := source(previous, "business"), source(current, "business")
	if previous.Revision != "gateway-v2" || previous.Decision != "ready_to_close" || proof.Status != "reported" ||
		current.Revision != "gateway-v3" || current.Decision != "needs_evidence" || current.Assignee != "business-assurance" ||
		oldRevision.Status != "revision_mismatch" || oldRevision.Assignee != current.Assignee || oldRevision.Run != proof.Run || proof.Run == "" ||
		len(oldRevision.Observations) != 2 || !reflect.DeepEqual(proof.Observations, oldRevision.Observations) ||
		!oldRevision.ObservedAt.Equal(proof.ObservedAt) || !oldRevision.LastValidAt.Equal(proof.ObservedAt) || !oldRevision.MissingSince.Equal(current.At) {
		t.Fatalf("earlier business evidence lost or counted for new revision: %+v", current)
	}
	missing := find(t, follow, "unobserved-mcp")
	external := source(missing, "external")
	if external.Status != "missing" || len(external.Observations) != 0 || missing.Assignee != "external-assurance" || missing.Decision != "needs_evidence" {
		t.Fatalf("missing observation described as delivered: %+v", missing)
	}
}

func TestCurrentReceiptSelection(t *testing.T) {
	e := openEngine(t, "", sample(t))
	first := command(t, e, Command{Action: "manual"}, wall)
	task := find(t, first, "unobserved-mcp")
	original, ok := CurrentExample(first, task.ID, wall)
	if !ok {
		t.Fatal("expected sample")
	}
	for _, id := range []string{"", "wrong", find(t, first, "support-mcp").ID} {
		if _, ok := CurrentExample(first, id, wall); ok {
			t.Fatal("sample selected without a matching task")
		}
	}
	if w := first.CurrentReceipt(wall.Add(-time.Nanosecond)); w == nil || w.Reason != "invalid_clock" || w.Status != "unavailable" {
		t.Fatal("clock rollback offered a receipt")
	}
	second := command(t, e, Command{Action: "manual"}, wall.Add(time.Minute))
	if _, ok := CurrentExample(second, task.ID, wall.Add(time.Minute)); ok {
		t.Fatal("new round substituted for old selection")
	}
	reject(t, e, original, wall.Add(time.Minute))
	current := find(t, second, "unobserved-mcp")
	if current.ID == task.ID || !current.DueAt.Equal(task.DueAt) || !current.ExpiresAt.Equal(wall.Add(16*time.Minute)) ||
		len(second.PastChecks) != 1 || second.PastChecks[0].Task.ID != task.ID {
		t.Fatal("new round lost the old handoff, cutoff or history")
	}
	if _, ok := CurrentExample(second, current.ID, wall.Add(15*time.Minute)); !ok {
		t.Fatal("previous cutoff applied to new round")
	}
	if _, ok := ExampleArchive(second, task.ID, wall.Add(15*time.Minute)); ok {
		t.Fatal("renewal extended the old receipt cutoff")
	}
	if repaired := command(t, e, Command{Action: "repair"}, wall.Add(16*time.Minute)); repaired.CurrentReceipt(wall.Add(16*time.Minute)) != nil {
		t.Fatal("the discovery sample crossed into repair")
	}
}
