package workbench

import (
	"reflect"
	"testing"
	"time"
)

func advisoryRecipientFixture(t *testing.T) *deliveryFixture {
	t.Helper()
	path, tokens := makePolicy(t)
	f := &deliveryFixture{t: t, key: tokens, dir: t.TempDir(), policy: path}
	f.open()
	t.Cleanup(func() { _ = f.s.close() })
	f.call("operator", "POST", "/api/advisories/sample/discovery", "", 200)
	f.id = subjectID(t, f.s, "mcp-secondary")
	f.route = "/api/cases/" + f.id
	now := time.Now().UTC()
	f.grant = responsibility{CaseID: f.id, Owner: "owner-mcp-secondary", Assignee: "local-operator", Approval: "review-board-19", From: now.Add(-time.Hour), Until: now.Add(time.Hour)}
	f.mandates(f.grant)
	f.open()
	return f
}

func TestAdvisorySiblingActionChangesPublicationOnly(t *testing.T) {
	f := advisoryRecipientFixture(t)
	tokens := f.key
	load := func(stage string) { f.call("operator", "POST", "/api/advisories/sample/"+stage, "", 200) }
	f.assign(0, "local-operator")
	noticeFor := func(subject string) notice {
		id := subjectID(t, f.s, subject)
		for _, n := range getOverview(t, f.h, tokens["operator"]).Notices {
			if n.ID == id {
				return n
			}
		}
		t.Fatal("missing notice for", subject)
		return notice{}
	}
	start := noticeFor("mcp-secondary")
	if !start.Unread || acknowledge(f.h, tokens["operator"], start) != 200 {
		t.Fatal("first notice")
	}
	unknown := noticeFor("mcp-unknown")
	if acknowledge(f.h, tokens["operator"], unknown) != 200 {
		t.Fatal("mark unrelated item read")
	}
	initial := deploymentFor(t, mcpAdvisory(t, f.s.read()), "mcp-secondary")
	first := f.brief("operator")
	if first == nil || first.Exercise || initial.Action != "upgrade_and_verify" {
		t.Fatal("missing original action or authorized receipt")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(first), 200)
	base, prior := f.state("received")
	if !prior.Read || base.Received != 1 || prior.Elapsed == nil {
		t.Fatal("missing real scoped baseline delivery")
	}
	before := f.s.read()
	original := before.byID[f.id]
	load("upgrade")
	nowState := f.s.read()
	live := noticeFor("mcp-live")
	secondary := noticeFor("mcp-secondary")
	later := deploymentFor(t, mcpAdvisory(t, nowState), "mcp-secondary")
	stale, row := f.state("stale")
	f.call("operator", "POST", f.route+"/receipt", receiptBody(first), 409)
	if stale.Received != 0 || stale.FromPublication != nil || !row.Previous.Equal(prior.Received) || later.Action != "confirm_runtime" {
		t.Fatalf("action or stale receipt not recognized: %s -> %s, %+v", initial.Action, later.Action, row)
	}
	if !reflect.DeepEqual(original.Events, nowState.byID[f.id].Events) || !reflect.DeepEqual(before.assignments[f.id], nowState.assignments[f.id]) || !row.Observed.Equal(prior.Observed) ||
		!row.KnownAt.Equal(prior.KnownAt) || !secondary.KnownAt.Equal(start.KnownAt) || later.Round != initial.Round ||
		later.Decision != initial.Decision || later.Artifact != initial.Artifact || !row.Assigned.Equal(prior.Assigned) {
		t.Fatal("sibling update changed observation, assignment, effective facts or case round")
	}
	if u := noticeFor("mcp-unknown"); u.Unread || u.Latest || u.Revision != unknown.Revision {
		t.Fatal("unchanged action misclassified")
	}
	t.Logf("action=%s -> %s receipt=409 state=%s primary revision=%d secondary revision=%d -> %d unread=%t latest=%t read=%t", initial.Action, later.Action, row.State, live.Revision, start.Revision, secondary.Revision, secondary.Unread, secondary.Latest, row.Read)
	t.Logf("observed=%s known_at=%s original publication=%s action change=%s current delivery publication=%s", row.Observed, row.KnownAt, prior.Published, live.At, row.Published)
	if secondary.Revision != live.Revision || secondary.Revision <= start.Revision || !secondary.At.Equal(live.At) || !secondary.Unread || !secondary.Latest || row.Read {
		t.Error("new advisory action must invalidate old read without borrowing sibling observations")
	}
	if !row.Published.Equal(live.At) {
		t.Error("publication did not advance to the action-changing transaction")
	}
	f.open()
	_, restored := f.state("stale")
	if !reflect.DeepEqual(restored, row) || !reflect.DeepEqual(noticeFor("mcp-secondary"), secondary) {
		t.Fatal("restore lost action or original clock")
	}
	second := f.brief("operator")
	if second == nil || second.Revision == first.Revision || second.Exercise {
		t.Fatal("new brief not bound to new action")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(second), 200)
	_, complete := f.state("received")
	expected := complete.Received.Sub(live.At).Milliseconds()
	if complete.Elapsed == nil || expected < 0 {
		t.Fatal("missing elapsed time")
	}
	t.Logf("case_id=%s second receipt at=%s elapsed=%dms, expected from action publication=%dms", f.id, complete.Received, *complete.Elapsed, expected)
	if *complete.Elapsed != expected || !complete.Published.Equal(live.At) {
		t.Error("timing included the superseded action after receipt")
	}
	if !reflect.DeepEqual(complete.ObservedElapsed, deliveryDelay(prior.Observed, complete.Received)) {
		t.Error("lost deployment observation clock")
	}
	load("rollback")
	g := mcpAdvisory(t, f.s.read())
	if g.Reopened != 1 || !deploymentFor(t, g, "mcp-live").Reopened || deploymentFor(t, g, "mcp-secondary").Reopened {
		t.Fatal("action update manufactured or hid a recurrence")
	}
	unchanged := noticeFor("mcp-secondary")
	_, stable := f.state("received")
	if unchanged.Revision != secondary.Revision || unchanged.Latest || !stable.Published.Equal(complete.Published) || !stable.Received.Equal(complete.Received) {
		t.Fatal("unchanged secondary action notified twice")
	}
}
