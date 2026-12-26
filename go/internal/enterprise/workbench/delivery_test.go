package workbench

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type deliveryFixture struct {
	t                      *testing.T
	s                      *session
	h                      http.Handler
	key                    map[string]string
	dir, policy, id, route string
	grant                  responsibility
}

func newDeliveryFixture(t *testing.T) *deliveryFixture {
	t.Helper()
	path, tokens := makePolicy(t)
	f := &deliveryFixture{t: t, key: tokens, dir: t.TempDir(), policy: path}
	f.open()
	t.Cleanup(func() { _ = f.s.close() })
	f.call("operator", "POST", "/api/sample", "", 200)
	f.id = subjectID(t, f.s, "support-mcp")
	f.route = "/api/cases/" + f.id
	now := time.Now().UTC().Truncate(time.Second)
	f.grant = responsibility{CaseID: f.id, Owner: "team-support-mcp", Assignee: "local-operator", Approval: "review-board-12", From: now.Add(-time.Hour), Until: now.Add(time.Hour)}
	return f
}

func (f *deliveryFixture) open() {
	f.t.Helper()
	if f.s != nil {
		if err := f.s.close(); err != nil {
			f.t.Fatal(err)
		}
	}
	s, err := newSession(f.dir, f.policy)
	if err != nil {
		f.t.Fatal(err)
	}
	f.s, f.h = s, s.handler(localHost)
}

func (f *deliveryFixture) mandates(grants ...responsibility) {
	f.t.Helper()
	p := leasePolicy(f.t, f.policy)
	p.Responsibilities = grants
	writeLeasePolicy(f.t, f.policy, p)
}

func (f *deliveryFixture) call(role, method, path, body string, status int) []byte {
	f.t.Helper()
	res := protectedRequest(f.h, f.key[role], method, path, body)
	if res.Code != status {
		f.t.Fatalf("%s %s %d expected %d, %.180s", role, path, res.Code, status, res.Body)
	}
	return res.Body.Bytes()
}

func (f *deliveryFixture) assign(version uint64, account string) {
	f.t.Helper()
	body, _ := json.Marshal(assignmentCommand{Action: "assign", Reference: "queue-9", Version: version, Assignee: account, Due: time.Now().UTC().Add(time.Hour)})
	f.call("admin", "POST", f.route+"/handoff", string(body), 200)
}

func (f *deliveryFixture) brief(role string) *confirmation {
	f.t.Helper()
	raw := f.call(role, "GET", f.route+"/brief", "", 200)
	var b caseBrief
	if json.Unmarshal(raw, &b) != nil || b.CaseID != f.id || strings.Contains(string(raw), f.grant.Approval) {
		f.t.Fatal("invalid summary or exposed mandate")
	}
	return b.Confirmation
}

func (f *deliveryFixture) state(expected string) (*deliverySummary, *deliveryRow) {
	f.t.Helper()
	summary := getOverview(f.t, f.h, f.key["operator"]).Delivery
	var view caseView
	if json.Unmarshal(f.call("operator", "GET", f.route, "", 200), &view) != nil || view.Delivery == nil {
		f.t.Fatal("missing case handoff")
	}
	for _, r := range summary.Rows {
		if r.ID != f.id {
			continue
		}
		if r.State != expected || !reflect.DeepEqual(&r, view.Delivery) {
			f.t.Fatalf("expected %s, overview %+v case %+v", expected, r, view.Delivery)
		}
		return summary, &r
	}
	f.t.Fatal("confirmed case omitted")
	return nil, nil
}

func receiptBody(c *confirmation) string {
	return fmt.Sprintf(`{"revision":"%s"}`, c.Revision)
}

func TestDeliveryBindsActualRecipientAndEvidence(t *testing.T) {
	f := newDeliveryFixture(t)
	start, initial := f.state("assignment")
	if initial.Read || initial.Accepted || start.Received != 0 || start.FromPublication != nil || len(start.Rows) < 2 {
		t.Fatal("invalid baseline")
	}
	f.assign(0, "local-operator")
	if f.brief("operator") != nil {
		t.Fatal("a display name authorized a receipt")
	}
	_, r := f.state("authority")
	if r.Assigned.IsZero() {
		t.Fatal("missing assignment")
	}
	n := getOverview(t, f.h, f.key["operator"]).Notices
	for _, notice := range n {
		if notice.ID == f.id && acknowledge(f.h, f.key["operator"], notice) != 200 {
			t.Fatal("mark read")
		}
	}
	f.call("operator", "POST", f.route+"/handoff", `{"action":"acknowledge","version":1,"reference":"queue-10"}`, 200)
	f.mandates(f.grant)
	f.open()
	before, row := f.state("assigned")
	if !row.Read || !row.Accepted || !row.Received.IsZero() || before.Received != 0 || before.FromPublication != nil {
		t.Fatal("ordinary handoff upgraded")
	}
	if f.brief("admin") != nil || f.brief("reviewer") != nil {
		t.Fatal("wrong recipient can acknowledge")
	}
	for _, role := range []string{"viewer", "reviewer"} {
		if getOverview(t, f.h, f.key[role]).Delivery != nil || strings.Contains(string(f.call(role, "GET", f.route, "", 200)), `"delivery"`) {
			t.Fatal("operator state leaked")
		}
	}
	f.call("viewer", "GET", f.route+"/brief", "", 403)
	// Even knowing the deterministic revision cannot replace opening the summary.
	w := f.s.read()
	b, _ := w.brief(f.id)
	expected, reason := f.s.access.deliveryAuthority().authorize(w, w.byID[f.id], b)
	if expected == nil || expected.Exercise {
		t.Fatalf("missing designated recipient %s", reason)
	}
	body := receiptBody(expected)
	endpoint := f.route + "/receipt"
	f.call("operator", "HEAD", f.route+"/brief", "", 200)
	f.state("assigned")
	f.call("operator", "POST", endpoint, body, 409)
	for _, bad := range []string{"{}", body + body, strings.Replace(body, "revision", "Revision", 1), strings.Replace(body, "}", `,"assignee":"local-operator"}`, 1), strings.Repeat("x", 300)} {
		f.call("operator", "POST", endpoint, bad, 400)
	}
	c := f.brief("operator")
	if c == nil || *c != *expected {
		t.Fatal("missing recipient confirmation")
	}
	_, opened := f.state("opened")
	if opened.Opened.IsZero() || !opened.Received.IsZero() {
		t.Fatal("reading was counted as receiving")
	}
	for _, role := range []string{"admin", "viewer", "reviewer"} {
		f.call(role, "POST", endpoint, body, 403)
	}
	f.call("operator", "POST", "/api/cases/missing/receipt", body, 404)
	f.call("operator", "POST", "/api/cases/"+subjectID(t, f.s, "mcp-live")+"/receipt", body, 409)
	f.open()
	prior := f.s.read()
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if res := protectedRequest(f.h, f.key["operator"], "POST", endpoint, body); res.Code != 200 {
				t.Errorf("concurrent receipt %d", res.Code)
			}
		})
	}
	wg.Wait()
	after := f.s.read()
	if after.sequence != prior.sequence+1 || !reflect.DeepEqual(prior.history, after.history) || !reflect.DeepEqual(prior.Cases, after.Cases) ||
		prior.inbox.delivery[f.id].receipt.Revision != "" {
		t.Fatal("retry, snapshot or history mutation")
	}
	d, received := f.state("received")
	if d.Received != 1 || d.Exercises != 0 || len(d.Rows) != len(start.Rows) || received.Elapsed == nil ||
		d.FromPublication == nil || d.FromPublication.Samples != 1 || d.FromPublication.P90 != *received.Elapsed ||
		d.FromPublication.Median != float64(*received.Elapsed) {
		t.Fatal("invalid statistics")
	}
	f.open()
	f.call("operator", "POST", endpoint, body, 200)
	if f.s.read().head != after.head {
		t.Fatal("duplicate wrote a journal entry")
	}
	_ = f.brief("operator")
	again, row := f.state("received")
	if !reflect.DeepEqual(d, again) || !row.Opened.Equal(opened.Opened) {
		t.Fatal("first receipt changed on restart or re-read")
	}
	f.assign(2, "local-operator")
	stale, r := f.state("stale")
	if stale.Received != 0 || r.Previous != received.Received || !r.Received.IsZero() || stale.FromPublication != nil {
		t.Fatal("inherited receipt")
	}
	f.call("operator", "POST", endpoint, body, 409)
	if next := f.brief("operator"); next == nil || *next == *c {
		t.Fatal("assignment revision unchanged")
	}
	f.assign(3, "local-admin")
	f.state("authority")
	f.call("operator", "GET", f.route+"/brief", "", 403)
	if f.brief("admin") != nil {
		t.Fatal("reassignment bypassed responsibility")
	}
}

func TestDeliveryWithdrawalAndWriteFailure(t *testing.T) {
	f := newDeliveryFixture(t)
	f.assign(0, "local-operator")
	for _, mutate := range []func(*responsibility){
		func(g *responsibility) { g.Assignee = "local-admin" },
		func(g *responsibility) { g.Owner = "other-team" },
		func(g *responsibility) { g.CaseID = strings.Repeat("b", 64) },
		func(g *responsibility) { g.Until = time.Now().UTC().Add(-time.Minute) },
		func(g *responsibility) { g.From = time.Now().UTC().Add(time.Minute) },
	} {
		bad := f.grant
		mutate(&bad)
		f.mandates(bad)
		if f.brief("operator") != nil {
			t.Fatal("wrong grant accepted")
		}
		f.state("authority")
	}
	f.mandates(f.grant)
	c := f.brief("operator")
	if c == nil {
		t.Fatal("no confirmation")
	}
	// Authorize the caller, then remove the responsibility just before commit.
	who := leasedActor(t, f.s, f.key["operator"])
	before := f.s.read()
	rec := logChange(who, "acknowledge", f.id, "evidence-receipt/v1")
	rec.Confirmation = c
	f.mandates()
	f.s.mu.Lock()
	err := f.s.commit(before, rec)
	f.s.mu.Unlock()
	if err == nil || !reflect.DeepEqual(before.inbox, f.s.read().inbox) || f.s.read().head != before.head {
		t.Fatal("staged an unauthorized receipt")
	}
	f.open()
	if before.head != f.s.read().head {
		t.Fatal("rejected transaction survived")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 409)
	grant := f.grant
	grant.Approval = "board-13"
	f.mandates(grant)
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 409)
	newBrief := f.brief("operator")
	if newBrief == nil || newBrief.Revision == c.Revision {
		t.Fatal("old approval survived")
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(newBrief), 200)
	f.state("received")
	f.mandates()
	after, row := f.state("authority")
	if row.Previous.IsZero() || after.Received != 0 || after.FromPublication != nil {
		t.Fatal("withdrawal counted as valid")
	}
	f.mandates(f.grant)
	w := f.s.read()
	a := f.s.access.deliveryAuthority()
	a.scope.Region = "unapproved"
	if a.row(w, w.byID[f.id], who).State != "authority" {
		t.Fatal("another scope accepted")
	}
	c = f.brief("operator")
	if c == nil {
		t.Fatal("missing fresh brief")
	}
	before = f.s.read()
	if err := f.s.db.Close(); err != nil {
		t.Fatal(err)
	}
	f.call("operator", "POST", f.route+"/receipt", receiptBody(c), 500)
	if before.head != f.s.read().head || !reflect.DeepEqual(before.inbox, f.s.read().inbox) {
		t.Fatal("failed commit changed handoff")
	}
	f.s.db = nil
	f.open()
	f.state("opened")
}

func TestDeliveryReopeningIsANewRound(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	upload := func(stage string) {
		t.Helper()
		if res := request(h, "POST", "/api/reports", advisoryFile(t, stage)); res.Code != 200 {
			t.Fatal(res.Body)
		}
	}
	upload("discovery")
	id := subjectID(t, s, "mcp-live")
	route := "/api/cases/" + id
	assign := func(version uint64) {
		t.Helper()
		b, _ := json.Marshal(assignmentCommand{Version: version, Action: "assign", Assignee: "on-call", Reference: "demo-9", Due: time.Now().UTC().Add(time.Hour)})
		if res := protectedRequest(h, "", "POST", route+"/handoff", string(b)); res.Code != 200 {
			t.Fatal(res.Body)
		}
	}
	assign(0)
	var b caseBrief
	raw := protectedRequest(h, "", "GET", route+"/brief", "")
	if json.Unmarshal(raw.Body.Bytes(), &b) != nil || b.Confirmation == nil || !b.Confirmation.Exercise {
		t.Fatal("missing exercise receipt")
	}
	body := receiptBody(b.Confirmation)
	post := func(status int) {
		t.Helper()
		if res := protectedRequest(h, "", "POST", route+"/receipt", body); res.Code != status {
			t.Fatalf("receipt status %d", res.Code)
		}
	}
	post(200)
	upload("discovery")
	d := getOverview(t, h, "").Delivery
	if d.Exercises != 1 || d.Received != 0 || d.FromPublication != nil {
		t.Fatal("incorrect exercise count")
	}
	upload("mcp-repair")
	post(409)
	if getOverview(t, h, "").Delivery.Exercises != 0 {
		t.Fatal("closed case remained active")
	}
	upload("recurrence")
	post(409)
	w := s.read()
	row := s.access.deliveryAuthority().row(w, w.byID[id], principal{Name: "local", Role: "admin"})
	if row == nil || row.State != "assignment" || row.Previous.IsZero() || !row.Assigned.IsZero() {
		t.Fatal("reopening inherited prior assignment")
	}
	assign(1)
	post(409)
	w = s.read()
	a := s.access.deliveryAuthority()
	conflict := *w.byID[id]
	lifecycle := *conflict.Lifecycle
	lifecycle.Conflict = true
	conflict.Lifecycle = &lifecycle
	if a.row(w, &conflict, principal{}) != nil {
		t.Fatal("conflict permitted")
	}
	changed := *w.byID[id]
	changed.Events = append([]Event(nil), changed.Events...)
	changed.Events[0].Artifact = "unavailable"
	if a.row(w, &changed, principal{}).State != "evidence" {
		t.Fatal("missing publication permitted")
	}
	if got := protectedRequest(w.Handler(localHost), "", "POST", route+"/receipt", body); got.Code < 400 {
		t.Fatal("read-only confirmation")
	}
}

func TestDeliveryIntervalsAndInvalidMandates(t *testing.T) {
	now := time.Now().UTC()
	r := responsibility{CaseID: strings.Repeat("1", 64), Owner: "team-one", Assignee: "account", Approval: "ok-1", From: now, Until: now.Add(time.Hour)}
	if !validResponsibilities([]responsibility{r}) || validResponsibilities([]responsibility{r, r}) ||
		validResponsibilities(make([]responsibility, 129)) || validResponsibilities([]responsibility{{}}) {
		t.Fatal("malformed mandate")
	}
	r.Approval = "secret-ignored"
	if validResponsibilities([]responsibility{r}) {
		t.Fatal("sensitive identifier")
	}
	if summarizeDelivery(nil) != nil || deliveryDelay(now, now.Add(-1)) != nil || deliveryDelay(time.Time{}, now) != nil ||
		deliveryDelay(now, now.AddDate(400, 0, 0)) != nil {
		t.Fatal("fabricated timing")
	}
	if got := summarizeDelivery([]int64{90, 1, 5, 6, 3, 8, 2, 9, 7, 4}); got.Samples != 10 || got.Median != 5.5 || got.P90 != 9 {
		t.Fatal(got)
	}
	if got := summarizeDelivery([]int64{17, 33, 12}); got.Median != 17 || got.P90 != 33 {
		t.Fatal(got)
	}
	var box inbox
	step := change{activity: activity{Actor: "operator", Role: "operator", Action: "acknowledge", CaseID: r.CaseID}, Confirmation: &confirmation{Revision: evidence.HashBytes([]byte("example"))}}
	if box.applyDelivery(step, true) == nil {
		t.Fatal("orphaned receipt")
	}
}
