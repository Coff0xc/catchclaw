package dispatch

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

var wall = time.Date(2026, 12, 21, 16, 0, 0, 0, time.UTC)

func file(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sample(t *testing.T) []byte {
	t.Helper()
	return file(t, "../workbench/material/perimeter.json")
}

func openEngine(t *testing.T, path string, raw []byte) *Engine {
	t.Helper()
	e, err := Open(path, raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	return e
}

func view(t *testing.T, e *Engine) Snapshot {
	t.Helper()
	s, err := e.View()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func command(t *testing.T, e *Engine, c Command, at time.Time) Snapshot {
	t.Helper()
	s, err := e.Apply(c, at)
	if err != nil {
		t.Fatalf("action %s: %v", c.Action, err)
	}
	return s
}

func tick(t *testing.T, e *Engine, at time.Time) Snapshot {
	t.Helper()
	s, err := e.Tick(at)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func reject(t *testing.T, e *Engine, c Command, at time.Time) {
	t.Helper()
	before := view(t, e)
	if _, err := e.Apply(c, at); err == nil {
		t.Fatalf("accepted invalid %s", c.Action)
	}
	if !reflect.DeepEqual(before, view(t, e)) {
		t.Fatalf("rejected %s altered previous state", c.Action)
	}
}

func find(t *testing.T, s Snapshot, subject string) Task {
	t.Helper()
	for _, v := range s.Tasks {
		if v.Subject == subject {
			return v
		}
	}
	t.Fatalf("missing %s", subject)
	return Task{}
}

func count(events []Event, kind string) int {
	n := 0
	for _, e := range events {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func TestDispatchMatchesCLIAndReopensOnce(t *testing.T) {
	e := openEngine(t, "", sample(t))
	p := view(t, e)
	if p.Preview.ExpectedTasks != 5 || len(p.Preview.MissingSources) != 1 || p.Coverage.Total != 0 || len(p.Tasks) != 0 {
		t.Fatal("incorrect preview")
	}
	reject(t, e, Command{Action: "repair"}, wall)
	a := command(t, e, Command{Action: "change"}, wall)
	want := Coverage{Total: 5, Verified: 4, Confirmed: 2, Expected: 2, Pending: 1, Unclaimed: 1}
	if a.Coverage != want || len(a.Reports) != 1 || len(a.Leads) != 1 || a.Leads[0].Status != "pending" {
		t.Fatalf("first coverage: %+v", a.Coverage)
	}
	mcp, missing := find(t, a, "support-mcp"), find(t, a, "unobserved-mcp")
	if mcp.Trigger != "change" || mcp.Assignee != "team-support-mcp" || mcp.Revision != "gateway-v1" ||
		mcp.Reason != "public_authentication_weakened" || missing.Assignee != "external-assurance" || missing.Status != "needs_evidence" || len(mcp.Requests) != 3 {
		t.Fatalf("incorrect handoff: %+v %+v", mcp, missing)
	}
	again := command(t, e, Command{Action: "change"}, wall.Add(time.Second))
	if !reflect.DeepEqual(a, again) {
		t.Fatal("duplicate trigger added work")
	}
	reject(t, e, Command{Action: "follow"}, wall)
	b := command(t, e, Command{Action: "repair"}, wall.Add(time.Second))
	verified := find(t, b, "support-mcp")
	if b.Coverage.Confirmed != 0 || b.Coverage.Expected != 4 || verified.Decision != "ready_to_close" || verified.CaseID != mcp.CaseID ||
		len(verified.Requests) != 4 || len(verified.Requests[3].Observations) != 2 {
		t.Fatalf("repair: %+v %+v", b.Coverage, verified)
	}
	c := command(t, e, Command{Action: "follow"}, wall.Add(2*time.Second))
	reopened := find(t, c, "support-mcp")
	if c.Coverage.Confirmed != 1 || reopened.Decision != "reopened" || reopened.Revision != "gateway-v3" || reopened.CaseID != mcp.CaseID {
		t.Fatal("rollback did not reopen the original case")
	}
	for _, action := range []string{"follow", "repair", "manual", "manual"} {
		c = command(t, e, Command{Action: action}, wall.Add(3*time.Second))
	}
	admin := find(t, c, "agent-admin")
	if admin.Decision != "needs_evidence" || admin.Reason != "follow_up_revision_requires_review" || admin.Assignee != e.driver.byRole["business"].AuthorityRef {
		t.Fatalf("cannot reuse business checks from gateway-v2: %+v", admin)
	}
	if len(c.Reports) != 5 || count(c.Events, "reopened") != 1 || count(c.Events, "assigned") != 2 {
		t.Fatalf("duplicate report or escalation: %d reports", len(c.Reports))
	}
	for i, name := range map[int]string{0: "discovery", 1: "api-repair", 2: "mcp-repair", 4: "recurrence"} {
		want := bytes.TrimSpace(file(t, "../workbench/sample/ingress-"+name+".json"))
		if !bytes.Equal(c.Reports[i], want) {
			t.Fatalf("%s differs from CLI", name)
		}
	}
}

func TestDurablePeriodicRecoveryAndIdempotency(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dispatch.db")
	raw := sample(t)
	e := openEngine(t, path, raw)
	c := Command{Action: "enable", IntervalSeconds: 10, RequestID: "rollout-1"}
	one := command(t, e, c, wall)
	if !one.Enabled || one.Round != 1 || !one.NextAt.Equal(wall.Add(10*time.Second)) {
		t.Fatal("periodic rollout")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.View(); err == nil {
		t.Fatal("closed queue readable")
	}
	e = openEngine(t, path, raw)
	if got := command(t, e, c, wall.Add(4*time.Minute)); !reflect.DeepEqual(got, one) {
		t.Fatal("command replay changed state")
	}
	reject(t, e, Command{Action: "manual", RequestID: c.RequestID}, wall)
	two := tick(t, e, wall.Add(305*time.Second))
	if two.Round != 9 || two.Coverage.Overdue != 3 || count(two.Events, "reassigned") != 3 {
		t.Fatalf("missed first catch-up or handoffs: round %d %+v", two.Round, two.Coverage)
	}
	for range 4 {
		two = tick(t, e, wall.Add(305*time.Second))
	}
	if two.Round != 31 || !two.NextAt.Equal(wall.Add(310*time.Second)) || two.Coverage.Overdue != 3 || len(two.Reports) != 1 ||
		find(t, two, "unobserved-mcp").Assignee != "on-call" {
		t.Fatalf("incorrect backlog: %d %+v", two.Round, two.Coverage)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e = openEngine(t, path, raw)
	if !reflect.DeepEqual(view(t, e), two) {
		t.Fatal("reopened snapshot changed")
	}
	all, err := e.History(0, 500)
	if err != nil || len(all) <= recentEvents || count(all, "round_complete") != 31 || count(all, "reassigned") != 3 || count(all, "assigned") != 2 {
		t.Fatalf("history missing or duplicate handoff: %v %d", err, len(all))
	}
	for i, ev := range all {
		if ev.Sequence != uint64(i+1) {
			t.Fatal("audit sequence gap")
		}
	}
	page, err := e.History(3, 5)
	if err != nil || !slices.Equal(page, all[3:8]) {
		t.Fatal("incorrect page")
	}
	command(t, e, Command{Action: "pause"}, wall.Add(306*time.Second))
	if s := tick(t, e, wall.Add(time.Hour)); s.Enabled || s.Round != 31 || !s.NextAt.IsZero() {
		t.Fatal("paused schedule advanced")
	}
}

func TestConcurrentReplayAndImmutableViews(t *testing.T) {
	e := openEngine(t, filepath.Join(t.TempDir(), "dispatch.db"), sample(t))
	var group sync.WaitGroup
	for range 12 {
		group.Go(func() {
			s, err := e.Apply(Command{Action: "manual", RequestID: "one"}, wall)
			if err != nil {
				t.Error(err)
				return
			}
			s.Tasks[0].Decision = "untrusted"
			s.Reports[0][0] = 'x'
		})
	}
	group.Wait()
	s := view(t, e)
	if s.Round != 1 || !json.Valid(s.Reports[0]) || s.Tasks[0].Decision == "untrusted" {
		t.Fatal("duplicate request or shared mutable view")
	}
}

func TestDatabaseRejectsOtherScopeAndDamage(t *testing.T) {
	raw := sample(t)
	path := filepath.Join(t.TempDir(), "dispatch.db")
	e := openEngine(t, path, raw)
	command(t, e, Command{Action: "manual"}, wall)
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	different := bytes.ReplaceAll(raw, []byte("example-enterprise"), []byte("another-synthetic-enterprise"))
	if bad, err := Open(path, different); err == nil {
		_ = bad.Close()
		t.Fatal("reused another tenant's durable queue")
	}
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error { return tx.Bucket(metaBucket).Put(checksumKey, []byte("invalid")) }); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if bad, err := Open(path, raw); err == nil {
		_ = bad.Close()
		t.Fatal("opened a damaged snapshot")
	}
}

func TestScopeAuthorityAndChecks(t *testing.T) {
	raw := sample(t)
	for _, bad := range [][]byte{
		bytes.ReplaceAll(raw, []byte("synthetic"), []byte("field")),
		bytes.Replace(raw, []byte("external-assurance"), []byte("PLATFORM-TEAM"), 1),
		bytes.Replace(raw, []byte("example-enterprise"), []byte("other"), 1),
		bytes.Replace(raw, []byte("prod-sim"), []byte("elsewhere"), 1),
	} {
		if e, err := Open("", bad); err == nil {
			_ = e.Close()
			t.Fatal("accepted invalid material")
		}
	}
	for _, tc := range []struct{ from, to, want string }{
		{`"outcome":"denied"`, `"outcome":"allowed"`, "failed"},
		{`"expected_revision":"gateway-v2"`, `"expected_revision":"gateway-v4"`, "needs_evidence"},
		{`"gateway-v2"`, `"unexpected"`, "ready_to_close"},
	} {
		e := openEngine(t, "", bytes.ReplaceAll(raw, []byte(tc.from), []byte(tc.to)))
		command(t, e, Command{Action: "manual"}, wall)
		s := command(t, e, Command{Action: "repair"}, wall)
		if got := find(t, s, "support-mcp").Decision; got != tc.want {
			t.Fatalf("expected %s got %s", tc.want, got)
		}
	}
}
