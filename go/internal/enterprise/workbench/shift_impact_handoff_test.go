package workbench

import (
	"reflect"
	"testing"
	"time"
)

func TestShiftImpactSurvivesCurrentHandoff(t *testing.T) {
	path, tokens := makePolicy(t)
	f := &deliveryFixture{t: t, key: tokens, dir: t.TempDir(), policy: path}
	f.open()
	t.Cleanup(func() { _ = f.s.close() })
	v := driveImpactShift(t, f.h, tokens["operator"], 7)
	initial := reviewImpact(t, f.h, tokens["operator"], v)
	original := f.s.read()
	f.id = subjectID(t, f.s, "support-mcp")
	f.route = "/api/cases/" + f.id

	// Re-read after each handoff event. A prior link must never project a
	// new recipient's state. The nine source reports themselves are stable.
	recheck := func(step string) {
		t.Helper()
		old := exerciseBody(guidedPlan{Revision: v.ImpactRevision})
		v = readShift(t, f.h, tokens["operator"])
		if v.ImpactRevision == "" || v.State != "complete" {
			t.Fatal("lost business comparison after", step)
		}
		assertNoShiftImpact(t, postedCheck(f.h, tokens["operator"], shiftImpactPath, old), 409)
		before := f.s.read()
		got := reviewImpact(t, f.h, tokens["operator"], v)
		if !reflect.DeepEqual(got, initial) || !reflect.DeepEqual(before.Cases, original.Cases) ||
			!reflect.DeepEqual(before.Artifacts, original.Artifacts) || f.s.read().head != before.head {
			t.Fatal("business evidence or audit changed during review", step)
		}
		f.open()
		if after := readShift(t, f.h, tokens["operator"]); after.ImpactRevision != v.ImpactRevision ||
			!reflect.DeepEqual(reviewImpact(t, f.h, tokens["operator"], after), initial) {
			t.Fatal("comparison changed on restart", step)
		}
	}

	f.assign(0, "local-operator")
	recheck("assignment")
	f.call("operator", "POST", f.route+"/handoff", `{"action":"acknowledge","version":1,"reference":"shift-accept"}`, 200)
	recheck("acceptance")
	now := time.Now().UTC().Truncate(time.Second)
	f.grant = responsibility{CaseID: f.id, Owner: "team-support-mcp", Assignee: "local-operator",
		Approval: "shift-review", From: now.Add(-time.Hour), Until: now.Add(time.Hour)}
	f.mandates(f.grant)
	f.open()
	c := f.brief("operator")
	if c == nil || c.Exercise {
		t.Fatal("no designated recipient")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 200)
	recheck("receipt")
	f.state("received")
	head := f.s.read().head
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 200)
	if f.s.read().head != head || readShift(t, f.h, tokens["operator"]).ImpactRevision != v.ImpactRevision {
		t.Fatal("duplicate receipt changed the revision")
	}
	f.assign(2, "local-admin")
	recheck("reassignment")
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 403)
}

func TestShiftImpactRejectsUnexpectedHandoffPublication(t *testing.T) {
	for _, event := range []activity{
		{Action: "assign", CaseID: "c1", Target: "team", Added: 1},
		{Action: "acknowledge", CaseID: "c1", Target: "team", Added: 1},
		{Action: "assign", Target: "team"},
		{Action: "acknowledge", CaseID: "c1"},
		{Action: "import", CaseID: "c1", Target: "team"},
	} {
		h := shiftPublications{count: 7, head: "last"}
		h.observe(event, "other")
		if !h.rejected || h.head != "last" || h.count != 7 {
			t.Fatal("unexpected publication retained the comparison", event.Action)
		}
	}
}
