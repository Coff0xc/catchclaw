package workbench

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func getInspection(t *testing.T, h http.Handler, token string) checkView {
	t.Helper()
	res := protectedRequest(h, token, "GET", "/api/checks", "")
	var v checkView
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &v) != nil || len(v.Reports) != 0 {
		t.Fatal("unexpected inspection view", res.Code)
	}
	return v
}

func inspectAction(t *testing.T, h http.Handler, token, action string) string {
	t.Helper()
	v := getInspection(t, h, token)
	if v.InspectionPlan == nil || v.InspectionPlan.Selection == "" {
		t.Fatal("missing selection")
	}
	return fmt.Sprintf(`{"action":%q,"selection":%q}`, action, v.InspectionPlan.Selection)
}

func TestCombinedWorkbenchRoleBoundary(t *testing.T) {
	path, users := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	op := users["operator"]
	start := inspectAction(t, h, op, dispatch.IncludeChecks)
	for _, role := range []string{"viewer", "reviewer"} {
		tok := users[role]
		preview := getInspection(t, h, tok)
		if preview.InspectionPlan == nil || preview.InspectionPlan.Selection != "" || preview.Inspection != nil ||
			postedCheck(h, tok, "/api/checks", start).Code != 403 {
			t.Fatal("role could schedule checks", role)
		}
	}
	if postedCheck(h, op, "/api/checks/receipt", start).Code != 400 || postedCheck(h, op, "/api/checks", `{"action":"include_checks"}`).Code != 409 ||
		postedCheck(h, op, "/api/checks", `{"action":"include_checks","verdict":"ok"}`).Code != 400 || s.read().sequence != 0 {
		t.Fatal("unapproved request")
	}
	if postedCheck(h, op, "/api/checks", start).Code != 200 {
		t.Fatal("operator could not select plan")
	}
	before := s.read()
	for _, role := range []string{"viewer", "reviewer", "operator", "admin"} {
		current := getInspection(t, h, users[role])
		if current.Inspection == nil || current.InspectionPlan == nil || current.Coverage.Total != 5 || current.Coverage.Pending != 1 || current.Coverage.Unclaimed != 1 ||
			len(current.Inspection.Handoffs) != 5 || current.Inspection.Report.Checks[2].Items[0].Payment.ExcessMinor != 1500 ||
			(current.InspectionPlan.Selection != "") != (role == "operator" || role == "admin") {
			t.Fatal("projection or authorization changed", role)
		}
	}
	if before.sequence != 1 || len(before.Artifacts) != 1 || len(before.Cases) != 5 {
		t.Fatalf("created unrelated cases: %d %d %d", before.sequence, len(before.Artifacts), len(before.Cases))
	}
	stop := inspectAction(t, h, op, dispatch.IngressOnly)
	if postedCheck(h, op, "/api/checks", `{"action":"change"}`).Code != 200 {
		t.Fatal("combined change failed")
	}
	v := getInspection(t, h, op)
	if v.Inspection.Round != 2 || v.Round != 2 || v.Phase != "discovery" || v.Inspection.Handoffs[0].SinceRound != 1 {
		t.Fatal("trigger did not share the round")
	}
	if postedCheck(h, op, "/api/checks", stop).Code != 409 || postedCheck(h, op, "/api/checks", start).Code != 409 {
		t.Fatal("stale selection accepted")
	}
	if postedCheck(h, op, "/api/checks", inspectAction(t, h, op, dispatch.IngressOnly)).Code != 200 {
		t.Fatal("failed to switch back")
	}
	if n := getInspection(t, h, op); n.Inspection != nil || n.Round != 2 || n.Coverage != v.Coverage || len(s.read().Cases) != len(before.Cases) {
		t.Fatal("changed the original checks")
	}
	scope := s.access.scope
	scope.Region = "not-registered"
	foreign := path + ".wrong-region"
	if err := initializeAccess(foreign, scope, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	other, err := newSession("", foreign)
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	if other.checks != nil || protectedRequest(other.handler(localHost), "", "GET", "/api/checks", "").Code == 200 {
		t.Fatal("foreign scope received a preview")
	}
}

func TestCombinedWorkbenchRestartWithoutBrowser(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	p := principal{Name: "local", Role: "admin"}
	at := time.Now().UTC().Add(-61 * time.Second)
	preview := s.checks.PreviewInspection(s.checkState)
	for _, cmd := range []dispatch.Command{{Action: dispatch.IncludeChecks, Selection: preview.Selection}, {Action: "enable", IntervalSeconds: 60}} {
		if err := s.advance(&cmd, at, p, "1"); err != nil {
			_ = s.close()
			t.Fatal(err)
		}
	}
	first := s.checkState.Inspection
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	stop := s.schedule(context.Background())
	deadline := time.Now().Add(8 * time.Second)
	for s.viewChecks().Round < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	next := s.viewChecks()
	if next.ScheduleError || next.Round != 2 || next.Inspection == nil || next.Inspection.Round != 2 ||
		!reflect.DeepEqual(first.Handoffs, next.Inspection.Handoffs) || len(s.read().Artifacts) != 1 || s.read().sequence != 3 {
		t.Fatal("lost or repeated work after restart")
	}
	h := s.handler(localHost)
	before := inspectAction(t, h, "", dispatch.IngressOnly)
	if postedCheck(h, "", "/api/checks", `{"action":"revoke"}`).Code != 200 {
		t.Fatal("revoke")
	}
	denied := getInspection(t, h, "")
	if denied.Inspection != nil || denied.InspectionPlan != nil || denied.Authorized || denied.Enabled {
		t.Fatal("retained check access")
	}
	if postedCheck(h, "", "/api/checks", `{"action":"resume"}`).Code != 200 {
		t.Fatal("renew")
	}
	after := getInspection(t, h, "")
	if after.Inspection != nil || after.InspectionPlan == nil || after.Enabled || postedCheck(h, "", "/api/checks", before).Code != 409 {
		t.Fatal("a renewed grant inherited extra checks")
	}
}

func TestCombinedInspectionPausedRecovery(t *testing.T) {
	f := recoveryWorkspace(t)
	s, err := newSession(f.source, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	p := leasedActor(t, s, f.tokens["admin"])
	cmd := dispatch.Command{Action: dispatch.IncludeChecks, Selection: s.checks.PreviewInspection(s.checkState).Selection}
	// Use the previous issue time. A future timestamp can cross the receipt
	// eligibility boundary between preview and restore on a slower host.
	if err := s.advance(&cmd, s.checkState.LastAt, p, "1"); err != nil {
		_ = s.close()
		t.Fatal(err)
	}
	want := s.checkState.Inspection
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	backup, target := filepath.Join(f.root, "saved"), filepath.Join(f.root, "new")
	saved := mustRecover(t, f.args("backup", f.source, backup, ""))
	preview := mustInspect(t, f.args("inspect", backup, target, saved.Digest))
	noRecoveryTarget(t, target)
	if preview.Tasks != 5 || preview.CurrentReceipt != "waiting" {
		t.Fatal("preview changed the ingress denominator or the receipt window")
	}
	t.Run("inconsistent journal", func(t *testing.T) {
		raw := loadRecoveryBytes(t, backup, recoveryFile)
		mixed := malformedSnapshot(t, raw, saved.Scope, dispatchEvents, func(b *recoveryBlock) {
			for i, row := range b.rows {
				var event dispatch.Event
				if json.Unmarshal(row.value, &event) != nil {
					t.Fatal("invalid fixture")
				}
				if event.Kind == "inspection_assigned" {
					event.Reason = want.Report.Revision
					b.rows[i].value = auditBytes(t, event)
					return
				}
			}
		})
		if _, err := decodeSnapshot(mixed, saved.Scope); err != nil || len(mixed) != len(raw) {
			t.Fatal("expected a structurally valid snapshot of the same length", err)
		}
		bad := t.TempDir()
		if err := os.WriteFile(filepath.Join(bad, recoveryFile), mixed, 0600); err != nil {
			t.Fatal(err)
		}
		for _, action := range []string{"inspect", "restore"} {
			rejectRecovery(t, f.args(action, bad, target, evidence.HashBytes(mixed)), target)
		}
		if evidence.HashBytes(loadRecoveryBytes(t, bad, recoveryFile)) != evidence.HashBytes(mixed) {
			t.Fatal("readback rewrote the input")
		}
	})
	mustRecover(t, append(f.args("restore", backup, target, saved.Digest), "--expect-preview", preview.Digest))
	restored, err := newSession(target, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.close()
	if restored.checkState.Enabled || !reflect.DeepEqual(want, restored.checkState.Inspection) {
		t.Fatal("restoring changed the assignments or started the scheduler")
	}
}
