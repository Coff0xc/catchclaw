package workbench

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestDeliveryLateRevisionAndContradictoryAdvisory(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.close() }()
	h := s.handler(localHost)
	importFile := func(a Artifact) {
		t.Helper()
		if res := request(h, "POST", "/api/reports", a); res.Code != 200 {
			t.Fatal(res.Body)
		}
	}
	original := firstSupply(t)
	importFile(advisoryInput(t, original))
	id := subjectID(t, s, "mcp-live")
	route := "/api/cases/" + id
	assign, _ := json.Marshal(assignmentCommand{Action: "assign", Assignee: "on-call", Reference: "ops-214", Due: time.Now().UTC().Add(time.Hour)})
	if res := protectedRequest(h, "", "POST", route+"/handoff", string(assign)); res.Code != 200 {
		t.Fatal(res.Body)
	}
	open := func() *confirmation {
		t.Helper()
		var b caseBrief
		if json.Unmarshal(request(h, "GET", route+"/brief").Body.Bytes(), &b) != nil {
			t.Fatal("summary")
		}
		return b.Confirmation
	}
	confirm := func(v *confirmation, status int) {
		t.Helper()
		if res := protectedRequest(h, "", "POST", route+"/receipt", receiptBody(v)); res.Code != status {
			t.Fatalf("receipt %d expected %d", res.Code, status)
		}
	}
	v := open()
	if v == nil {
		t.Fatal("missing initial grant")
	}
	confirm(v, 200)
	// A refresh can carry newer proof even when decision, owner and round
	// remain identical. A duplicate or older report does not become current.
	update := firstSupply(t)
	update.At = update.At.Add(time.Minute)
	update.KnownAt = update.At
	ref := &update.Findings[0].Evidence[1]
	ref.Observation = evidence.HashBytes([]byte("runtime-refreshed"))
	ref.ObservedAt = ref.ObservedAt.Add(time.Minute)
	importFile(advisoryInput(t, update))
	confirm(v, 409)
	d := getOverview(t, h, "").Delivery
	if d.Exercises != 0 || len(d.Rows) != 1 || d.Rows[0].State != "stale" || d.Rows[0].Published.Before(d.Rows[0].Previous) {
		t.Fatalf("old receipt survived evidence refresh %+v", d)
	}
	newStep := open()
	if newStep == nil || *newStep == *v {
		t.Fatal("new digest required")
	}
	confirm(newStep, 200)
	importFile(advisoryInput(t, original))
	confirm(newStep, 200)
	// A truncated activity view must not truncate the journal-derived metric.
	for range 260 {
		if got := request(h, "GET", "/api/reports/r1"); got.Code != 200 {
			t.Fatal(got.Code)
		}
	}
	if err = s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h = s.handler(localHost)
	if len(s.read().audit) != 256 || getOverview(t, h, "").Delivery.Exercises != 1 {
		t.Fatal("receipt lost beyond visible audit history")
	}
	confirm(newStep, 200)
	update.Findings[0].Advisory.Releases[1].Version = "unverified-version"
	importFile(advisoryInput(t, update))
	confirm(newStep, 409)
	if open() != nil || getOverview(t, h, "").Delivery.Exercises != 0 {
		t.Fatal("conflicting evidence allowed acknowledgement")
	}
}
