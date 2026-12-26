package workbench

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
)

func claimGatewayUI(t *testing.T, h http.Handler, token string) checkView {
	t.Helper()
	v := archivedChecks(t, h, token)
	if len(v.Leads) != 1 || v.Leads[0].Status != "pending" || v.GatewayTask != "" || v.Coverage.Total != 5 {
		t.Fatal("initial candidate already registered")
	}
	r := postedCheck(h, token, "/api/checks", fmt.Sprintf(`{"action":"claim","lead_id":%q}`, v.Leads[0].ID))
	if r.Code != 200 {
		t.Fatalf("claim HTTP %d: %.160s", r.Code, r.Body.String())
	}
	v = archivedChecks(t, h, token)
	if v.GatewayTask == "" || v.Coverage.Total != 6 || v.Coverage.Verified != 4 || v.Links[v.GatewayTask] == "" ||
		v.ClaimedGateway != nil || v.Leads[0].ClaimGrant != v.Grant || len(v.PastChecks) != 1 {
		t.Fatal("missing sixth task or premature evidence")
	}
	return v
}

func gatewayExamplePath(id, sample string) string {
	return "/api/checks/example?gateway_task=" + url.QueryEscape(id) + "&sample=" + sample
}

func gatewayBody(t *testing.T, h http.Handler, token, id, sample string) string {
	t.Helper()
	r := protectedRequest(h, token, "GET", gatewayExamplePath(id, sample), "")
	var c dispatch.Command
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &c) != nil || c.Action != dispatch.ClaimedGateway ||
		c.Receipt == nil || c.Receipt.TaskID != id || c.Receipt.AuthorityRef != "platform-team" || c.Receipt.Revision != "candidate-gateway-v1" {
		t.Fatalf("gateway command HTTP %d %.150s", r.Code, r.Body.String())
	}
	return r.Body.String()
}

func TestChecksGatewayProtectedReceiptAndRecovery(t *testing.T) {
	f := recoveryWorkspace(t)
	s, err := newSession(f.source, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	op, viewer := f.tokens["operator"], f.tokens["viewer"]
	v := claimGatewayUI(t, h, op)
	id := v.GatewayTask
	body := gatewayBody(t, h, op, id, "aligned")
	conflict := gatewayBody(t, h, op, id, "disputed")
	path := gatewayExamplePath(id, "aligned")
	original := s.read()
	for _, role := range []string{"viewer", "reviewer"} {
		who := f.tokens[role]
		if archivedChecks(t, h, who).GatewayTask != id || protectedRequest(h, who, "GET", path, "").Code != 403 ||
			postedCheck(h, who, "/api/checks", body).Code != 403 {
			t.Fatalf("incorrect read or write permission for %s", role)
		}
	}
	if protectedRequest(h, "", "GET", path, "").Code != 401 || postedCheck(h, "", "/api/checks", body).Code != 401 {
		t.Fatal("anonymous delivery accepted")
	}
	for _, bad := range []string{
		gatewayExamplePath(v.Tasks[0].ID, "aligned"), gatewayExamplePath(id, "other"), path + "&sample=disputed",
		path + "&archive_task=" + url.QueryEscape(v.PastChecks[0].Task.ID), path + "&gateway_task=" + url.QueryEscape(id),
		"/api/checks/example?gateway_task=" + url.QueryEscape(id),
	} {
		if protectedRequest(h, op, "GET", bad, "").Code != 404 {
			t.Fatal("invalid gateway example selector", bad)
		}
	}
	archive := "/api/checks?archive_task=" + url.QueryEscape(v.PastChecks[0].Task.ID) + "&archive_round=1"
	for _, p := range []string{"/api/checks/receipt", archive} {
		if r := postedCheck(h, op, p, body); r.Code != 400 {
			t.Fatal("other receipt path accepted gateway command", r.Code)
		}
	}
	for _, bad := range []string{
		strings.Replace(body, `"action":`, `"action":"claimed_gateway","action":`, 1),
		strings.Replace(body, `"grant":1`, `"grant":1,"decision":"expected"`, 1),
	} {
		if postedCheck(h, op, "/api/checks", bad).Code != 400 {
			t.Fatal("ambiguous or caller-supplied result accepted")
		}
	}
	for _, bad := range []string{
		strings.Replace(body, "platform-team", "external-assurance", 1),
		strings.ReplaceAll(body, "candidate-mcp-binding-v1", "candidate-mcp-binding-v2"),
		strings.Replace(body, "claimed_gateway", "receipt", 1),
		strings.Replace(body, "example-enterprise", "other-enterprise", 1),
	} {
		if postedCheck(h, op, "/api/checks", bad).Code != 409 {
			t.Fatal("changed provenance improved the task")
		}
	}
	if s.read().sequence != original.sequence || !reflect.DeepEqual(v, archivedChecks(t, h, op)) {
		t.Fatal("rejection mutated the workspace")
	}
	r := postedCheck(h, op, "/api/checks", body)
	if r.Code != 200 {
		t.Fatalf("gateway HTTP %d %.240s", r.Code, r.Body.String())
	}
	got := archivedChecks(t, h, viewer)
	state := s.read()
	c := state.byID[v.Links[id]]
	if got.ClaimedGateway == nil || got.ClaimedGateway.TaskID != id || got.ClaimedGateway.Decision != "expected" ||
		got.GatewayTask != "" || got.Coverage.Verified != 5 || len(state.Artifacts) != len(original.Artifacts)+1 ||
		state.sequence != original.sequence+1 || c == nil || c.Decision != "expected" || c.Lifecycle.CloseRecommended ||
		!reflect.DeepEqual(got.PastChecks, v.PastChecks) || !reflect.DeepEqual(got.Tasks[:5], v.Tasks[:5]) {
		t.Fatalf("sixth task/report did not reconcile independently: %+v", got.Coverage)
	}
	for _, task := range v.Tasks[:5] {
		caseID := v.Links[task.ID]
		if !reflect.DeepEqual(state.byID[caseID], original.byID[caseID]) {
			t.Fatal("unrelated case changed", task.Subject)
		}
	}
	if postedCheck(h, op, "/api/checks", conflict).Code != 409 || protectedRequest(h, op, "GET", path, "").Code != 404 {
		t.Fatal("second alternative accepted")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	backup, target := filepath.Join(f.root, "gateway-backup"), filepath.Join(f.root, "gateway-restore")
	b := mustRecover(t, f.args("backup", f.source, backup, ""))
	mustRecover(t, f.args("restore", backup, target, b.Digest))
	for _, dir := range []string{f.source, target} {
		reopened, err := newSession(dir, f.policy)
		if err != nil {
			t.Fatal(err)
		}
		h = reopened.handler(localHost)
		if postedCheck(h, op, "/api/checks", body).Code != 200 || reopened.read().sequence != state.sequence ||
			!reflect.DeepEqual(archivedChecks(t, h, viewer), got) || reopened.read().byID[c.ID].Decision != "expected" {
			t.Fatal("restarted or restored state changed the original delivery")
		}
		if err := reopened.close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestChecksGatewayStandaloneImportIsNotAReceipt(t *testing.T) {
	local := func() (*session, http.Handler, checkView) {
		s, err := newSession("", "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := s.close(); err != nil {
				t.Error(err)
			}
		})
		h := s.handler(localHost)
		checkCommand(t, h, `{"action":"change"}`)
		return s, h, claimGatewayUI(t, h, "")
	}
	a, h, v := local()
	cmd := gatewayBody(t, h, "", v.GatewayTask, "disputed")
	got := checkCommand(t, h, cmd)
	c := a.read().byID[v.Links[v.GatewayTask]]
	if got.ClaimedGateway == nil || got.ClaimedGateway.Reason != "authentication_not_reconciled" || got.Coverage.Verified != 4 ||
		got.Coverage.Pending != 2 || c.Decision != "needs_evidence" || c.Lifecycle.CloseRecommended {
		t.Fatal("disagreement became a positive result")
	}
	report := a.read().Artifacts["r3"]
	b, h, v := local()
	if res := request(h, "POST", "/api/reports", report); res.Code != 200 {
		t.Fatalf("standalone import: %d %.150s", res.Code, res.Body.String())
	}
	after := archivedChecks(t, h, "")
	if !reflect.DeepEqual(after, v) || after.ClaimedGateway != nil || len(b.read().Artifacts) != 3 ||
		postedCheck(h, "", "/api/checks", string(report.Raw)).Code != 400 {
		t.Fatal("standalone case import satisfied a scoped source request")
	}
	real := gatewayBody(t, h, "", v.GatewayTask, "disputed")
	accepted := checkCommand(t, h, real)
	if accepted.ClaimedGateway == nil || len(b.read().Artifacts) != 3 || accepted.Coverage.Verified != 4 {
		t.Fatal("receipt not joined to existing import")
	}
}
