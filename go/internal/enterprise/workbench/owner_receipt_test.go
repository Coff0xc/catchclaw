package workbench

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
)

func ownerWorkflow(t *testing.T) *deliveryFixture {
	t.Helper()
	return ownerWorkflowAt(t, time.Time{})
}

func ownerWorkflowAt(t *testing.T, at time.Time) *deliveryFixture {
	t.Helper()
	file, tokens := ownerPolicy(t)
	f := &deliveryFixture{t: t, policy: file, key: tokens, dir: t.TempDir(), grant: leasePolicy(t, file).Responsibilities[0]}
	f.open()
	t.Cleanup(func() {
		if f.s != nil {
			_ = f.s.close()
		}
	})
	var v checkView
	if at.IsZero() {
		v = ownerCommand(f, "operator", `{"action":"change","request_id":"owner-check"}`, 200)
	} else {
		if err := f.s.advance(&dispatch.Command{Action: "change", RequestID: "owner-check"}, at, leasedActor(t, f.s, f.key["operator"]), "1"); err != nil {
			t.Fatal(err)
		}
		v = f.s.viewChecks()
	}
	f.id = subjectID(t, f.s, ownerDemoSubject)
	f.route = "/api/cases/" + f.id
	if f.id != f.grant.CaseID || v.Coverage.Total != 5 || v.Coverage.Confirmed != 2 || v.Coverage.Pending != 1 || v.Coverage.Unclaimed != 1 {
		t.Fatal("unexpected owner exercise scope")
	}
	return f
}

func ownerCommand(f *deliveryFixture, role, body string, status int) checkView {
	f.t.Helper()
	r := postedCheck(f.h, f.key[role], "/api/checks", body)
	var v checkView
	if r.Code != status || status == 200 && json.Unmarshal(r.Body.Bytes(), &v) != nil {
		f.t.Fatalf("check failed with %d, expected %d, %.150s", r.Code, status, r.Body.String())
	}
	return v
}

func ownerTask(f *deliveryFixture) dispatch.Task {
	f.t.Helper()
	for _, t := range f.s.checkState.Tasks {
		if t.Subject == ownerDemoSubject {
			return t
		}
	}
	f.t.Fatal("support task missing")
	return dispatch.Task{}
}

func ownerOpen(f *deliveryFixture, role string) *confirmation {
	f.t.Helper()
	version := f.s.current.assignments[f.id].Version
	f.assign(version, "local-"+role)
	if f.brief(role) != nil {
		f.t.Fatal("assignment automatically accepted")
	}
	f.call(role, "POST", f.route+"/handoff", fmt.Sprintf(`{"action":"acknowledge","version":%d,"reference":"owner-accepted"}`, version+1), 200)
	c := f.brief(role)
	if c == nil || c.Exercise {
		f.t.Fatal("authorized recipient cannot open current task")
	}
	return c
}

func TestOwnerVerifiedReceiptAndRestart(t *testing.T) {
	f := ownerWorkflow(t)
	task := ownerTask(f)
	f.call("operator", "GET", f.route, "", 200)
	c := ownerOpen(f, "operator")
	if f.brief("admin") != nil {
		t.Fatal("administrator implicitly signed for the owner")
	}
	f.call("admin", "POST", f.route+"/receipt", receiptBody(c), 403)
	f.call("reviewer", "POST", f.route+"/receipt", receiptBody(c), 403)
	f.call("operator", "POST", f.route+"/receipt", fmt.Sprintf(`{"revision":"%s","received_at":"2020-01-01T00:00:00Z"}`, c.Revision), 400)
	_, row := f.state("opened")
	if !row.Accepted || !row.Received.IsZero() {
		t.Fatal("opened or accepted was counted as received")
	}
	f.open()
	before := f.s.current.sequence
	const n = 16
	var wg sync.WaitGroup
	results := make(chan string, n)
	for range n {
		wg.Go(func() {
			r := protectedRequest(f.h, f.key["operator"], http.MethodPost, f.route+"/receipt", receiptBody(c))
			if r.Code != 200 {
				t.Errorf("receipt %d", r.Code)
			}
			results <- r.Body.String()
		})
	}
	wg.Wait()
	close(results)
	var first string
	for result := range results {
		if first == "" {
			first = result
		}
		if result != first {
			t.Fatal("same receipt has different stamps")
		}
	}
	if f.s.current.sequence != before+1 {
		t.Fatal("non-idempotent receipt")
	}
	_, row = f.state("received")
	due := f.s.current.assignments[f.id].Due
	f.open()
	if got := f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 200); string(got) != first || f.s.current.sequence != before+1 {
		t.Fatal("lost response duplicated a receipt")
	}
	f.s.pulse(task.DueAt)
	if f.s.checkState.Coverage.Overdue != 2 || ownerTask(f).Overdue || ownerTask(f).Assignee != ownerDemoTeam || f.s.due(task.DueAt.Add(time.Second)) {
		t.Fatal("owner timer and evidence clocks diverged")
	}
	if f.s.current.assignments[f.id].Due != due || row.Received.IsZero() || f.s.current.byID[f.id].Lifecycle.CloseRecommended {
		t.Fatal("receipt altered repair")
	}
	f.open()
	f.state("received")
}

func TestOwnerNoReceiptTimeoutAndNamedBackup(t *testing.T) {
	f := ownerWorkflow(t)
	task := ownerTask(f)
	prior := ownerOpen(f, "operator")
	due := f.s.current.assignments[f.id].Due
	f.s.pulse(task.DueAt)
	if v := ownerTask(f); v.Status != "escalated" || !v.Overdue || f.s.checkState.Coverage.Overdue != 3 {
		t.Fatal("reading a summary stopped escalation")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(prior), 409)
	f.call("admin", "POST", f.route+"/receipt", receiptBody(prior), 403)
	f.open()
	next := ownerOpen(f, "admin")
	if prior.Revision == next.Revision || !due.Equal(f.s.current.assignments[f.id].Due) {
		t.Fatal("backup inherited proof or lost repair deadline")
	}
	f.call("admin", "POST", f.route+"/receipt", receiptBody(prior), 409)
	f.call("admin", "POST", f.route+"/receipt", receiptBody(next), 200)
	f.s.pulse(task.DueAt.Add(time.Minute))
	f.open()
	f.state("received")
	if tsk := ownerTask(f); tsk.Status != "escalated" || !tsk.Overdue || tsk.Assignee != "on-call" {
		t.Fatal("backup erased escalation")
	}
	count := 0
	for _, event := range f.s.checkState.Events {
		if event.TaskID == task.ID && event.Kind == "reassigned" {
			count++
		}
	}
	if count != 1 || len(f.s.current.history[f.id]) != 4 {
		t.Fatal("missing or repeated redirection")
	}
	// We advanced only the scheduler clock. The later human receipt was
	// recorded before that simulated transfer, so the duration is unknown.
	if m := ownerStats(f, "admin"); m.UnknownTime != 1 || m.Late != 0 || m.FromFirstLocalObservation != nil {
		t.Fatal("mixed clocks became a local latency")
	}
}

func TestOwnerRestoreKeepsHistoricalProof(t *testing.T) {
	f := ownerWorkflow(t)
	prior := ownerOpen(f, "operator")
	f.call("operator", "POST", f.route+"/receipt", receiptBody(prior), 200)
	original := f.s.current.inbox.delivery[f.id].receipt
	if err := f.s.close(); err != nil {
		t.Fatal(err)
	}
	f.s = nil
	f.dir = ownerRestore(t, f.dir, f.policy, f.key)
	f.open()
	_, row := f.state("stale")
	if f.s.current.inbox.delivery[f.id].receipt != original || !row.Previous.Equal(original.Stamp.At) || !row.Received.IsZero() {
		t.Fatal("restoration promoted or discarded old proof")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(prior), 409)
	if f.brief("operator") != nil {
		t.Fatal("restored assignment remained live")
	}
	current := ownerOpen(f, "operator")
	if current.Revision == prior.Revision {
		t.Fatal("restored receipt revision reused")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(current), 200)
	raw := string(f.call("operator", "GET", f.route, "", 200))
	for _, ref := range []string{f.grant.Approval, f.grant.Dispatch.SubjectRef, f.s.access.ownerRealm, f.s.access.ownerEpoch()} {
		if strings.Contains(raw, ref) {
			t.Fatal("private authority leaked in case")
		}
	}
}
