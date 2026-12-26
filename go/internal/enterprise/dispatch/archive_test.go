package dispatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func originalAndNext(t *testing.T, e *Engine) (Snapshot, Command) {
	t.Helper()
	first := command(t, e, Command{Action: "enable"}, wall)
	r := recovery(t, first)
	second := tick(t, e, wall.Add(5*time.Minute))
	if first.Round != 1 || second.Round != 2 || second.Coverage.Verified != 4 || second.Coverage.Pending != 1 ||
		len(second.PastChecks) != 1 || !reflect.DeepEqual(second.PastChecks[0].Task.Requests, find(t, first, "unobserved-mcp").Requests) ||
		second.PastChecks[0].ArchiveStatus(second, wall.Add(6*time.Minute)) != "waiting" {
		t.Fatalf("missing R1 request or R2 waiting task: %+v", second.PastChecks)
	}
	return second, Command{Action: ArchiveReceipt, ArchiveRound: 1, Receipt: &r}
}

func TestArchiveOriginalRoundConcurrentRestartAndRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "current.db")
	raw := sample(t)
	e := openEngine(t, path, raw)
	r2, c := originalAndNext(t, e)
	now := wall.Add(6 * time.Minute)
	reject(t, e, Command{Action: "receipt", Receipt: c.Receipt}, now)
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	prior := file(t, path)
	e = openEngine(t, path, raw)
	const n = 12
	results := make(chan error, n)
	for i := range n {
		go func() {
			dup := c
			dup.RequestID = fmt.Sprintf("late-%d", i)
			_, err := e.Apply(dup, now)
			results <- err
		}()
	}
	for range n {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	got := view(t, e)
	first := got.PastChecks[0]
	rec := first.Receipt
	if rec == nil || !rec.ReceivedAt.Equal(now) || !rec.ObservedAt.Equal(first.Task.At.Add(-time.Minute)) ||
		!rec.KnownAt.Equal(c.Receipt.KnownAt) || rec.LagMS != 360000 || rec.Digest == "" ||
		rec.SourceRun == "" || rec.Observation == "" || !first.SupersededAt.Equal(wall.Add(5*time.Minute)) ||
		!first.Task.ExpiresAt.Equal(wall.Add(receiptLifetime)) || first.Task.Decision != "needs_evidence" {
		t.Fatalf("incomplete or altered R1: %+v", first)
	}
	event := got.Events[len(got.Events)-1]
	if event.Kind != "receipt_archived" || event.Round != 1 || event.TaskID != first.Task.ID ||
		event.ArchiveDigest != rec.Digest || event.At != now || len(got.Events) != len(r2.Events)+1 {
		t.Fatalf("unexpected dispatch: %+v", event)
	}
	// Everything except the new event and R1 delivery stays byte-for-byte equivalent.
	expected := r2
	expected.Events = append(expected.Events, event)
	expected.PastChecks[0].Receipt = rec
	if !reflect.DeepEqual(expected, got) {
		t.Fatal("archive changed current work, reports or ownership")
	}
	state, err := e.decode()
	if err != nil || len(state.Submitted) != 0 || len(state.RunHashes) != 0 || bytes.Contains(e.raw, []byte("external-unobserved-mcp-recovered")) {
		t.Fatalf("archived file escaped into active state: %v", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e = openEngine(t, path, raw)
	if replay := command(t, e, c, now.Add(time.Minute)); !reflect.DeepEqual(replay, got) {
		t.Fatal("restart or replay changed first receipt")
	}
	history, err := e.History(0, 500)
	if err != nil || count(history, "receipt_archived") != 1 || count(history, "receipt_accepted") != 0 {
		t.Fatal("unexpected historical delivery count", err)
	}
	next := tick(t, e, wall.Add(10*time.Minute))
	if next.Round != 3 || next.Coverage.Verified != 4 || next.Coverage.Pending != 1 || len(next.PastChecks) != 2 ||
		next.PastChecks[1].Receipt != nil || !pendingExternal(find(t, next, "unobserved-mcp")) {
		t.Fatal("old evidence carried forward")
	}
	restored := filepath.Join(dir, "restored.db")
	if err := os.WriteFile(restored, prior, 0600); err != nil {
		t.Fatal(err)
	}
	rollback := openEngine(t, restored, raw)
	if v := view(t, rollback); v.PastChecks[0].Receipt != nil || count(v.Events, "receipt_archived") != 0 || v.Round != 2 {
		t.Fatal("restored snapshot borrowed a future receipt")
	}
	reject(t, rollback, c, wall.Add(receiptLifetime))
	if replay := command(t, rollback, c, now); !reflect.DeepEqual(replay, got) {
		t.Fatal("restored replay differs")
	}
}

func TestArchiveBoundsAndAuthority(t *testing.T) {
	e := openEngine(t, "", sample(t))
	v, c := originalAndNext(t, e)
	now := wall.Add(6 * time.Minute)
	if cmd, ok := ExampleArchive(v, c.Receipt.TaskID, now); !ok || !reflect.DeepEqual(cmd, c) {
		t.Fatal("example did not bind original round")
	}
	for _, tm := range []time.Time{{}, wall.Add(4 * time.Minute), wall.Add(receiptLifetime), wall.Add(receiptLifetime + time.Nanosecond)} {
		reject(t, e, c, tm)
		if _, ok := ExampleArchive(v, c.Receipt.TaskID, tm); ok {
			t.Fatal("offered invalid historical sample")
		}
	}
	for _, bad := range []Command{
		{Action: ArchiveReceipt, Receipt: c.Receipt},
		{Action: ArchiveReceipt, ArchiveRound: 1},
		{Action: ArchiveReceipt, ArchiveRound: 2, Receipt: c.Receipt},
		{Action: ArchiveReceipt, ArchiveRound: 1, Receipt: c.Receipt, Reason: "claim"},
		{Action: "manual", ArchiveRound: 1},
		{Action: "receipt", ArchiveRound: 1, Receipt: c.Receipt},
	} {
		reject(t, e, bad, now)
	}
	for _, modify := range []func(*Receipt){
		func(x *Receipt) { x.TaskID = find(t, v, "unobserved-mcp").ID },
		func(x *Receipt) { x.Grant++ },
		func(x *Receipt) { x.AuthorityRef = "platform-team" },
		func(x *Receipt) { x.Revision = "gateway-v2" },
		func(x *Receipt) { x.KnownAt = time.Time{} },
		func(x *Receipt) { x.KnownAt = v.PastChecks[0].Task.At },
		func(x *Receipt) { x.KnownAt = x.KnownAt.Add(24 * time.Hour) },
		func(x *Receipt) { x.Export = replacement(x.Export, "unobserved-mcp-binding-v1", "wrong-binding") },
		func(x *Receipt) {
			x.Export = replacement(x.Export, "unobserved-mcp.entry.example", "other.entry.example")
		},
		func(x *Receipt) { x.Export = replacement(x.Export, "example-enterprise", "other") },
		func(x *Receipt) { x.Export = replacement(x.Export, "eu-demo", "other") },
		func(x *Receipt) { x.Export = replacement(x.Export, "prod-sim", "other") },
		func(x *Receipt) { x.Export = replacement(x.Export, "12:00:00", "11:59:00") },
		func(x *Receipt) { x.Export = replacement(x.Export, "12:00:00", "12:03:00") },
		func(x *Receipt) { x.Export = replacement(x.Export, "2026-12-20", "2026-12-18") },
		func(x *Receipt) {
			x.Export = replacement(x.Export, "external-unobserved-mcp-recovered", "initial-external")
		},
	} {
		x := *c.Receipt
		modify(&x)
		bad := c
		bad.Receipt = &x
		reject(t, e, bad, now)
	}
	got := command(t, e, c, now)
	if _, ok := ExampleArchive(got, c.Receipt.TaskID, now); ok {
		t.Fatal("already received sample offered")
	}
	conflict := *c.Receipt
	conflict.Export = replacement(conflict.Export, "private", "public")
	reject(t, e, Command{Action: ArchiveReceipt, ArchiveRound: 1, Receipt: &conflict}, now)
	revoked := command(t, e, Command{Action: "revoke"}, now)
	if len(revoked.PastChecks) != 0 || revoked.Authorized {
		t.Fatal("revoked history visible")
	}
	reject(t, e, c, now)
	resumed := command(t, e, Command{Action: "resume"}, now)
	if resumed.PastChecks[0].Receipt == nil || resumed.Coverage.Verified != 4 {
		t.Fatal("lost prior history or applied to new grant")
	}
	reject(t, e, c, now)
	c.Receipt.Grant = resumed.Grant
	reject(t, e, c, now)
}

func TestArchiveNoSweepHostRollbackAndChangedRevision(t *testing.T) {
	e := openEngine(t, filepath.Join(t.TempDir(), "joined.db"), sample(t))
	first := command(t, e, Command{Action: "manual"}, wall)
	in := recovery(t, first)
	cmd := Command{Action: ArchiveReceipt, RequestID: "late-commit", ArchiveRound: 1, Receipt: &in}
	v := command(t, e, Command{Action: "manual"}, wall.Add(time.Second))
	now := wall.Add(6 * time.Minute)
	failure := errors.New("reject host transaction")
	_, err := e.ApplyTo(cmd, now, func(_ *bolt.Tx, reports []json.RawMessage, digest string) error {
		if len(reports) != 0 || digest == "" {
			t.Fatal("history submission emitted a new report")
		}
		return failure
	})
	if !errors.Is(err, failure) || !reflect.DeepEqual(v, view(t, e)) {
		t.Fatal("host rejection was not atomic", err)
	}
	got := command(t, e, cmd, now)
	if got.PastChecks[0].Receipt == nil || got.Coverage.Overdue != 0 || !reflect.DeepEqual(got.Tasks, v.Tasks) ||
		count(got.Events, "reassigned") != 0 || count(got.Events, "overdue") != 0 {
		t.Fatal("archive changed assignees or consumed the failed request")
	}
	active := recovery(t, v)
	changed := command(t, e, Command{Action: "repair"}, now)
	if find(t, changed, "unobserved-mcp").Revision == active.Revision || changed.PastChecks[1].ArchiveStatus(changed, now) != "unavailable" {
		t.Fatal("old revision still available")
	}
	reject(t, e, Command{Action: ArchiveReceipt, ArchiveRound: 2, Receipt: &active}, now)
}

func TestArchiveRequiresOriginalRequestAndTimes(t *testing.T) {
	e := openEngine(t, "", sample(t))
	v, c := originalAndNext(t, e)
	now := wall.Add(6 * time.Minute)
	if v.PastChecks[0].ArchiveStatus(v, wall.Add(receiptLifetime)) != "expired" {
		t.Fatal("original cutoff is inclusive")
	}
	for _, alter := range []func(*PastCheck){
		func(p *PastCheck) { p.Task.IssuedAt = time.Time{} },
		func(p *PastCheck) { p.Task.ExpiresAt = time.Time{} },
		func(p *PastCheck) { p.SupersededAt = time.Time{} },
		func(p *PastCheck) { p.Task.At = time.Time{} },
		func(p *PastCheck) { p.Task.KnownAt = time.Time{} },
		func(p *PastCheck) { p.Task.KnownAt = p.Task.KnownAt.Add(time.Minute) },
		func(p *PastCheck) { p.Task.ExpiresAt = p.Task.ExpiresAt.Add(time.Minute) },
		func(p *PastCheck) { p.Window = now.Format(time.RFC3339Nano) },
		func(p *PastCheck) { p.Task.RouteRef = "other.entry.example" },
		func(p *PastCheck) { p.Task.BindingID = "other-binding" },
		func(p *PastCheck) { p.Task.CaseID = "other-case" },
		func(p *PastCheck) {
			for i, r := range p.Task.Requests {
				if r.Role == "external" {
					p.Task.Requests[i].SourceID = "other-source"
				}
			}
		},
		func(p *PastCheck) {
			for i, r := range p.Task.Requests {
				if r.Role == "gateway" {
					p.Task.Requests[i].ObservedAt = time.Time{}
				}
			}
		},
	} {
		candidate, err := e.decode()
		if err != nil {
			t.Fatal(err)
		}
		alter(&candidate.PastChecks[0])
		if err := e.advance(&candidate, c, now); err == nil {
			t.Fatal("fabricated identity or time from the active round")
		}
	}
	// Old v1 stores have active tasks and event references, but no retained
	// request. The event log alone is insufficient to accept a response.
	v.PastChecks = nil
	s, err := e.decode()
	if err != nil {
		t.Fatal(err)
	}
	s.Snapshot = v
	e.raw, err = json.Marshal(s)
	if err != nil || bytes.Contains(e.raw, []byte("past_checks")) {
		t.Fatal("invalid legacy fixture")
	}
	reject(t, e, c, now)
	next := command(t, e, Command{Action: "manual"}, now)
	if len(next.PastChecks) != 1 || next.PastChecks[0].Round != 2 {
		t.Fatal("failed to upgrade the next complete request")
	}
	reject(t, e, c, now)
}

func TestArchiveBoundedHistoryAndRunReuse(t *testing.T) {
	e := openEngine(t, "", sample(t))
	second, first := originalAndNext(t, e)
	now := wall.Add(6 * time.Minute)
	command(t, e, first, now)
	third := command(t, e, Command{Action: "manual"}, now)
	duplicate := recovery(t, second)
	if _, ok := ExampleArchive(third, duplicate.TaskID, now); ok {
		t.Fatal("single-run example offered for a second delivery")
	}
	reject(t, e, Command{Action: ArchiveReceipt, ArchiveRound: 2, Receipt: &duplicate}, now)
	if len(third.PastChecks) != 2 || third.PastChecks[1].Receipt != nil {
		t.Fatal("reused run recorded as a second arrival")
	}
	// Fill the retention buffer with actual, distinct dispatch request IDs.
	// Rapid manual rounds can exceed the bound before the original expires.
	for range MaxPastChecks - 1 {
		third = command(t, e, Command{Action: "manual"}, now)
	}
	if len(third.PastChecks) != MaxPastChecks || third.PastOmitted != 1 || third.PastChecks[0].Round != 2 ||
		third.PastChecks[MaxPastChecks-1].Round != third.Round-1 || len(third.Events) != recentEvents {
		t.Fatalf("retention: %d kept, %d omitted", len(third.PastChecks), third.PastOmitted)
	}
	reject(t, e, first, now)
	if _, ok := ExampleArchive(third, first.Receipt.TaskID, now); ok {
		t.Fatal("evicted request offered")
	}
}

func TestArchiveSupervisedCommitRespectsOriginalDeadline(t *testing.T) {
	d := newDrill(t)
	a, _ := d.acquire(t)
	v := deliver(t, a, Command{Action: "manual", RequestID: "R1"})
	in := recovery(t, v)
	d.nominate("worker-b", 2, 1, wall.Add(5*time.Minute))
	b, _ := d.acquire(t)
	second := deliver(t, b, Command{Action: "manual", RequestID: "R2"})
	d.nominate("worker-a", 3, 1, wall.Add(receiptLifetime-time.Second))
	a, _ = d.acquire(t)
	c := Command{Action: ArchiveReceipt, ArchiveRound: 1, RequestID: "late-1", Receipt: &in}
	attempt, err := a.Prepare(c)
	if err != nil {
		t.Fatal(err)
	}
	d.now = wall.Add(receiptLifetime)
	if _, err := attempt.Commit(); !errors.Is(err, errFenced) {
		t.Fatalf("expired commit: %v", err)
	}
	if !reflect.DeepEqual(reconcile(t, a).Snapshot, second) {
		t.Fatal("past cutoff write changed dispatch")
	}
	if _, err := a.Prepare(c); err == nil {
		t.Fatal("recovery extended original receipt window")
	}
}
