package dispatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inspection"
	bolt "go.etcd.io/bbolt"
)

func testInspectionPlan(t *testing.T) *inspection.Plan {
	t.Helper()
	p, err := inspection.New(file(t, "../workbench/material/supply.json"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func planCommand(t *testing.T, e *Engine, action string) Command {
	t.Helper()
	v := view(t, e)
	preview := e.PreviewInspection(v)
	if preview == nil || preview.Selection == "" {
		t.Fatal("no inspection preview")
	}
	return Command{Action: action, Selection: preview.Selection}
}

func matchAssignment(t *testing.T, s Snapshot, subject string) InspectionHandoff {
	t.Helper()
	for _, h := range s.Inspection.Handoffs {
		if h.Subject == subject {
			return h
		}
	}
	t.Fatal("missing local assignment", subject)
	return InspectionHandoff{}
}

func TestCombinedChecksAtEachRound(t *testing.T) {
	e, err := AttachWithPlan(nil, sample(t), "", testInspectionPlan(t))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	initial := view(t, e)
	if initial.Round != 0 || initial.Inspection != nil || initial.Schema != Schema {
		t.Fatal("preview enabled extra checks")
	}
	optIn := planCommand(t, e, IncludeChecks)
	optIn.RequestID = "combine-01"
	want := command(t, e, optIn, wall)
	if !want.ValidEnvelope() || want.Round != 1 || want.Schema == Schema || want.Coverage.Total != 5 || want.Coverage.Pending != 1 ||
		want.Coverage.Confirmed != 2 || want.Coverage.Expected != 2 || want.Coverage.Unclaimed != 1 ||
		want.Inspection == nil || len(want.Inspection.Handoffs) != 5 || len(want.Reports) != 1 {
		t.Fatal("unexpected combined plan", want.Coverage)
	}
	first := matchAssignment(t, want, "mcp-live")
	pay := matchAssignment(t, want, "PAY-421")
	if pay.SinceRound != 1 || pay.Assignee != "team-payments" || pay.Kind != "refund" || matchAssignment(t, want, "returns-assistant").Assignee != "team-returns" ||
		matchAssignment(t, want, "mcp-unknown").Assignee != "platform-team" || find(t, want, "unobserved-mcp").Decision != "needs_evidence" {
		t.Fatal("affected teams or evidence requests conflated")
	}
	if !reflect.DeepEqual(want, command(t, e, optIn, wall.Add(time.Hour))) {
		t.Fatal("request ID replay advanced time")
	}
	stop := planCommand(t, e, IngressOnly)
	next := command(t, e, Command{Action: "manual"}, wall.Add(time.Second))
	if !reflect.DeepEqual(next.Inspection.Handoffs, want.Inspection.Handoffs) || count(next.Events, "inspection_assigned") != 5 {
		t.Fatal("unchanged handoff restarted")
	}
	reject(t, e, stop, wall)
	repair := command(t, e, Command{Action: "repair"}, wall.Add(2*time.Second))
	if repair.Phase != phaseRepair || len(repair.Inspection.Handoffs) != 4 || repair.Inspection.Report.Checks[1].Items[0].Decision != "fixed" ||
		matchAssignment(t, repair, pay.Subject) != pay || count(repair.Events, "inspection_superseded") != 1 {
		t.Fatal("upgrade incorrectly ended another assignment")
	}
	for _, subject := range []string{"mcp-secondary", "mcp-unknown"} {
		before, after := matchAssignment(t, want, subject), matchAssignment(t, repair, subject)
		if before.ID != after.ID || before.Basis == after.Basis || after.SinceRound != 1 {
			t.Fatal("new runtime should refresh the basis of the same action", subject)
		}
	}
	follow := command(t, e, Command{Action: "follow"}, wall.Add(3*time.Second))
	again := matchAssignment(t, follow, "mcp-live")
	if again.ID == first.ID || again.SinceRound != 4 || matchAssignment(t, follow, pay.Subject) != pay ||
		count(follow.Events, "inspection_assigned") != 6 || count(follow.Events, "inspection_refreshed") != 4 || count(follow.Events, "inspection_checked") != 4 {
		t.Fatal("recurrence missed or duplicated")
	}
	// These copies are returned to a reader and must not alias the durable result.
	follow.Inspection.Handoffs[0].Subject = "replacement"
	follow.Inspection.Report.Checks[2].Items[0].Payment.GrossMinor = 1
	if current := view(t, e).Inspection; current.Handoffs[0].Subject == "replacement" || current.Report.Checks[2].Items[0].Payment.GrossMinor != 17500 {
		t.Fatal("caller mutation reached state")
	}
	last := command(t, e, planCommand(t, e, IngressOnly), wall.Add(4*time.Second))
	if last.Inspection != nil || last.Schema != Schema || last.Round != 4 || last.Grant != 1 || last.Coverage != follow.Coverage {
		t.Fatal("withdrawal altered ingress")
	}
	reject(t, e, Command{Action: IncludeChecks, Selection: optIn.Selection}, wall)
}

func TestCombinedSelectionAndGrant(t *testing.T) {
	ingress := openEngine(t, "", sample(t))
	e, err := AttachWithPlan(nil, sample(t), "", testInspectionPlan(t))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	on := planCommand(t, e, IncludeChecks)
	reject(t, ingress, on, wall)
	for _, bad := range []Command{
		{Action: IncludeChecks}, {Action: IncludeChecks, Selection: "wrong"},
		{Action: IngressOnly, Selection: on.Selection}, {Action: "manual", Selection: on.Selection},
		{Action: IncludeChecks, Selection: on.Selection, Reason: "other"}, {Action: IncludeChecks, Selection: on.Selection, IntervalSeconds: 2},
	} {
		reject(t, e, bad, wall)
	}
	s := command(t, e, on, wall)
	oldOff := planCommand(t, e, IngressOnly)
	command(t, e, Command{Action: "enable", IntervalSeconds: 10}, wall)
	future := tick(t, e, wall.Add(30*time.Second))
	if future.Round != 4 || future.Inspection.Round != 4 || count(future.Events, "inspection_checked") != 4 || !reflect.DeepEqual(s.Inspection.Handoffs, future.Inspection.Handoffs) {
		t.Fatal("missed windows or duplicate assignments")
	}
	future = command(t, e, Command{Action: "pause"}, wall.Add(31*time.Second))
	if tick(t, e, wall.Add(60*time.Second)).Round != future.Round || future.Inspection == nil {
		t.Fatal("pause lost current proof or kept scheduling")
	}
	revoked := command(t, e, Command{Action: "revoke"}, wall.Add(61*time.Second))
	if e.PreviewInspection(revoked) != nil || revoked.Inspection != nil || revoked.Enabled || revoked.Authorized {
		t.Fatal("revocation leaked a preview or queue")
	}
	renewed := command(t, e, Command{Action: "resume"}, wall.Add(62*time.Second))
	raw, err := json.Marshal(renewed)
	if err != nil || renewed.Inspection != nil || renewed.Schema != Schema || renewed.Enabled || bytes.Contains(raw, []byte("PAY-421")) || bytes.Contains(raw, []byte("team-returns")) {
		t.Fatal("grant renewal restored additional access")
	}
	reject(t, e, oldOff, wall)
	reject(t, e, on, wall)
	latest := command(t, e, planCommand(t, e, IncludeChecks), wall.Add(63*time.Second))
	if latest.Grant != 2 || matchAssignment(t, latest, "PAY-421").ID == matchAssignment(t, s, "PAY-421").ID {
		t.Fatal("old grant crossed into resumed plan")
	}
}

func TestCombinedCommitRollbackAndCompatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	db, err := bolt.Open(path, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	material := sample(t)
	p := testInspectionPlan(t)
	e, err := AttachWithPlan(db, material, "", p)
	if err != nil {
		t.Fatal(err)
	}
	start := planCommand(t, e, IncludeChecks)
	start.RequestID = "same-request"
	failed := errors.New("synthetic host write rolled back")
	before := view(t, e)
	if _, err := e.ApplyTo(start, wall, func(tx *bolt.Tx, reports []json.RawMessage, _ string) error {
		if len(reports) != 1 || tx == nil {
			t.Fatal("missing joined transaction")
		}
		return failed
	}); !errors.Is(err, failed) || !reflect.DeepEqual(before, view(t, e)) {
		t.Fatal("published after failed host write", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e, err = AttachWithPlan(db, material, "", p)
	if err != nil {
		t.Fatal(err)
	}
	var digest string
	join := func(_ *bolt.Tx, _ []json.RawMessage, d string) error { digest = d; return nil }
	actual, err := e.ApplyTo(start, wall, join)
	if err != nil || actual.Round != 1 || digest == "" {
		t.Fatal("request ID consumed by a failed commit", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Attach(db, material, digest); err == nil {
		t.Fatal("ingress-only engine ignored active plan")
	}
	other, err := inspection.New(bytes.Replace(file(t, "../workbench/material/supply.json"), []byte("runtime-v1"), []byte("runtime-revised"), 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AttachWithPlan(db, material, digest, other); err == nil {
		t.Fatal("source changed on restart")
	}
	e, err = AttachWithPlan(db, material, digest, p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actual, view(t, e)) {
		t.Fatal("lost original evidence on restart")
	}
	if _, err = e.ApplyTo(planCommand(t, e, IngressOnly), wall.Add(time.Second), join); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	old, err := Attach(db, material, digest)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if updated := command(t, old, Command{Action: "manual"}, wall.Add(2*time.Second)); updated.Schema != Schema || updated.Round != 2 || updated.Inspection != nil {
		t.Fatal("explicit rollback failed")
	}
}

func TestCombinedConcurrentSelection(t *testing.T) {
	e, err := AttachWithPlan(nil, sample(t), "", testInspectionPlan(t))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	c := planCommand(t, e, IncludeChecks)
	c.RequestID = "one-click"
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			if s, err := e.Apply(c, wall); err != nil || s.Round != 1 || s.Inspection == nil {
				t.Error("concurrent retry", err)
			}
		})
	}
	wg.Wait()
	v := view(t, e)
	if count(v.Events, "inspection_checked") != 1 || count(v.Events, "inspection_assigned") != 5 {
		t.Fatal("duplicated concurrent action")
	}
	for _, event := range v.Events {
		if strings.HasPrefix(event.Kind, "inspection_") && (event.Assignee != "" || event.TaskID != "") {
			t.Fatal("exposed an individual assignment in ingress history")
		}
	}
}
