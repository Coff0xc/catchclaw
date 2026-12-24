package dispatch

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func fixture(t *testing.T) Material {
	t.Helper()
	var m Material
	if err := json.Unmarshal(sample(t), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func materialBytes(t *testing.T, m Material) []byte {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestGatewayEventsResolveOriginalExports(t *testing.T) {
	m := fixture(t)
	path := filepath.Join(t.TempDir(), "queue.db")
	e := openEngine(t, path, sample(t))
	notify := func(i int) Command {
		return Command{Action: "change", Observation: &Observation{AuthorityRef: "platform-team", Grant: 1, Export: m.Exports[i]}}
	}
	reject(t, e, notify(2), wall)
	reject(t, e, notify(3), wall)
	wrong := notify(1)
	wrong.Observation.AuthorityRef = "external-assurance"
	reject(t, e, wrong, wall)
	edited := notify(1)
	edited.Observation.Export = replacement(edited.Observation.Export, "gateway-v1", "gateway-v9")
	reject(t, e, edited, wall)
	first := command(t, e, notify(1), wall)
	if first.Round != 1 || first.Coverage.Confirmed != 2 || first.Coverage.Pending != 1 {
		t.Fatal(first.Coverage)
	}
	reject(t, e, notify(6), wall)
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e = openEngine(t, path, sample(t))
	if !reflect.DeepEqual(first, command(t, e, notify(1), wall.Add(time.Second))) {
		t.Fatal("replayed notification changed persistent state")
	}
	second := command(t, e, notify(3), wall.Add(time.Minute))
	if second.Phase != "repair" || find(t, second, "support-mcp").Decision != "ready_to_close" {
		t.Fatal("policy change was not independently verified")
	}
	reject(t, e, notify(1), wall.Add(time.Minute))
	third := command(t, e, notify(6), wall.Add(2*time.Minute))
	if third.Phase != "follow" || find(t, third, "support-mcp").Decision != "reopened" || count(third.Events, "reopened") != 1 ||
		count(third.Events, "change_received") != 3 || !reflect.DeepEqual(third, command(t, e, notify(6), wall.Add(2*time.Minute))) {
		t.Fatal("missing or duplicated notification")
	}
	command(t, e, Command{Action: "revoke"}, wall.Add(3*time.Minute))
	command(t, e, Command{Action: "resume"}, wall.Add(4*time.Minute))
	reject(t, e, notify(6), wall.Add(4*time.Minute))
}

func TestNoCrossBindingAndNoSilentDenominatorLoss(t *testing.T) {
	m := fixture(t)
	updated := replacement(m.Exports[0], "initial-assets", "renewed-assets")
	updated = replacement(updated, "12:00:00", "12:20:00")
	updated = replacement(updated, "support-mcp-binding-v1", "support-mcp-binding-v2")
	m.Exports = append(m.Exports, updated)
	e := openEngine(t, "", materialBytes(t, m))
	a := command(t, e, Command{Action: "manual"}, wall)
	b := command(t, e, Command{Action: "repair"}, wall.Add(time.Minute))
	old, newTask := find(t, a, "support-mcp"), find(t, b, "support-mcp")
	if old.CaseID == newTask.CaseID || newTask.Decision != "needs_evidence" || newTask.Reason != "gateway_binding_mismatch" ||
		b.Coverage.Total != 5 || count(b.Events, "binding_retired") != 1 || b.Coverage.Unclaimed != 2 {
		t.Fatalf("mixed two route bindings: %+v, %+v", newTask, b.Coverage)
	}
	// A stale inventory must not transfer its previous decisions into a
	// subsequent round, silently drop the denominator or retire bindings.
	m = fixture(t)
	d := time.Date(2026, 12, 20, 12, 1, 0, 0, time.UTC)
	m.Cutoffs = &Cutoffs{Discovery: d, Repair: d.Add(20 * time.Minute), Follow: d.Add(30 * time.Minute), MaxAgeMS: 120000}
	e = openEngine(t, "", materialBytes(t, m))
	a = command(t, e, Command{Action: "manual"}, wall)
	command(t, e, Command{Action: "claim", LeadID: a.Leads[0].ID}, wall)
	b = command(t, e, Command{Action: "repair"}, wall.Add(time.Minute))
	item := find(t, b, "candidate-mcp")
	if b.Coverage.Total != 6 || b.Coverage.Pending != 6 || b.Coverage.Verified != 0 || item.Assignee != e.driver.byRole["asset"].AuthorityRef ||
		item.Requests[0].LastValidAt.IsZero() || item.Requests[0].MissingSince != m.Cutoffs.Repair || count(b.Events, "binding_retired") != 0 {
		t.Fatalf("inventory gap ignored: %+v, %+v", item, b.Coverage)
	}
}

func TestIncompleteTimeAndManualHandoff(t *testing.T) {
	e := openEngine(t, "", sample(t))
	in := observation(t, "other")
	in.Export = replacement(in.Export, `"started_at": "2026-12-20T12:00:00Z",`, "")
	reject(t, e, Command{Action: "observe", Observation: in}, wall)
	in = observation(t, "support-mcp")
	reject(t, e, Command{Action: "observe", Observation: in}, wall)
	s := command(t, e, Command{Action: "manual"}, wall)
	c := Command{Action: "reassign", TaskID: find(t, s, "support-mcp").ID, Reason: "declined"}
	s = command(t, e, c, wall.Add(time.Minute))
	if s.Coverage.Overdue != 0 {
		t.Fatal("declined task should not yet count as overdue")
	}
	s = tick(t, e, wall.Add(escalationDelay))
	if s.Coverage.Overdue != 3 || count(s.Events, "overdue") != 1 || count(s.Events, "reassigned") != 3 {
		t.Fatal("manual handoff caused a duplicate timeout")
	}
}

func TestNoRepairWithoutChangeOrCurrentBusinessEvidence(t *testing.T) {
	m := fixture(t)
	m.Changes = nil
	e := openEngine(t, "", materialBytes(t, m))
	command(t, e, Command{Action: "manual"}, wall)
	command(t, e, Command{Action: "repair"}, wall)
	two := command(t, e, Command{Action: "manual"}, wall)
	if v := find(t, two, "support-mcp"); v.Reason != "change_reference_missing" || v.Decision != "needs_evidence" || v.Assignee != "platform-team" {
		t.Fatal("healthy readback silently resolved the previous finding")
	}
	m = fixture(t)
	m.Exports[5] = replacement(m.Exports[5], "gateway-v2", "wrong-revision")
	e = openEngine(t, "", materialBytes(t, m))
	command(t, e, Command{Action: "manual"}, wall)
	two = command(t, e, Command{Action: "repair"}, wall)
	if v := find(t, two, "support-mcp"); v.Decision != "needs_evidence" || v.Assignee != e.driver.byRole["business"].AuthorityRef || v.Requests[3].Status != "incomplete" {
		t.Fatal("wrong-version business results did not return to their source")
	}
}
