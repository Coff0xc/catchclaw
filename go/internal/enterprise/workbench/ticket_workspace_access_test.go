package workbench

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

func TestTicketWorkspaceRegistrationModes(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "pending")
	for _, args := range [][]string{
		{"--ticket-queue", dir, "--reports", root, "--check"},
		{"--ticket-queue", dir, "--init-access", filepath.Join(root, "policy.json")},
		{"--ticket-queue", dir, "--analyze", "ticket"},
	} {
		if err := Run(args, io.Discard, io.Discard); err == nil {
			t.Fatal("queue registered outside interactive mode", args)
		}
	}
	set := flag.NewFlagSet("ticket", flag.ContinueOnError)
	queue := set.String("ticket-queue", "", "")
	if set.Parse([]string{"--ticket-queue", dir}) != nil {
		t.Fatal("flag")
	}
	for _, state := range []string{dir, root, filepath.Join(dir, "nested")} {
		if validateTicketDirectories(set, state, *queue, "", "") == nil {
			t.Fatal("overlapping workspace and queue", state)
		}
	}
	if err := validateTicketDirectories(set, filepath.Join(root, "workspace"), *queue, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("registered a queue by creating it")
	}
}

func TestTicketWorkspaceRoleAndViewGuards(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	freshLocalQueue(t, dir, false)
	path, tokens := makePolicy(t)
	s, h := ticketDesk(t, dir, "", path)
	defer s.close()
	if res := protectedRequest(h, tokens["admin"], "POST", "/api/advisories/sample/upgrade", ""); res.Code != 200 {
		t.Fatal(res.Body)
	}
	raw := protectedRequest(h, tokens["operator"], "GET", ticketAPI+"template/default", "").Body.Bytes()
	rev := currentRevision(t, h, tokens["operator"], raw)
	other := currentRevision(t, h, tokens["reviewer"], raw)
	if other == rev {
		t.Fatal("actor-independent snapshot")
	}
	denied := func(role, action, revision string, body []byte, want int) {
		t.Helper()
		r := queuePost(h, tokens[role], action, revision, body)
		if r.Code != want || r.Header().Get("Content-Disposition") != "" || r.Header().Get(ticketRevisionHeader) != "" ||
			bytes.Contains(r.Body.Bytes(), []byte("mcp-")) || bytes.Contains(r.Body.Bytes(), []byte("queue_ref")) {
			t.Fatal(role, action, r.Code, r.Body)
		}
	}
	for _, route := range []string{"queue", "handoff"} {
		denied("", route, rev, raw, 401)
		denied("viewer", route, rev, raw, 403)
		denied("operator", route, "", raw, 409)
		denied("operator", route, other, raw, 409)
		denied("operator", route+"?dir=other", rev, raw, 400)
		denied("operator", route, rev, bytes.Replace(raw, []byte("example-enterprise"), []byte("other"), 1), 403)
		denied("operator", route, rev, bytes.Replace(raw, []byte(`"deliveries"`), []byte(`"receipt":"made-up","deliveries"`), 1), 400)
	}
	denied("reviewer", "handoff", other, raw, 403)
	ref := downloadHandoff(t, h, tokens["operator"], rev, raw)
	stageHandoff(t, dir, ref, "live")
	useQueue(t, dir, func(q *ticket.Queue) error { return q.Send(queueClock(11), "owner-1", 1, "") })
	if got := readTicketQueue(t, h, tokens["reviewer"], other, raw); got.CanExport || got.Rows[0].Receipt != "" ||
		got.Rows[0].To != "" || got.Rows[0].State != "delivered" {
		t.Fatal("reviewer needed only the summary", got)
	}
	if got := readTicketQueue(t, h, tokens["operator"], rev, raw); got.Rows[0].Receipt == "" || !got.CanExport {
		t.Fatal("operator lost the scoped receipt", got)
	}
	original := leasePolicy(t, path)
	for _, action := range []string{"current", "queue", "handoff"} {
		changeDuringUpload(t, h, tokens["operator"], ticketAPI+action, raw, map[string]string{ticketRevisionHeader: rev}, func() {
			next := leasePolicy(t, path)
			for i, u := range next.Users {
				if u.Role == "operator" {
					next.Users[i].Revoked = true
				}
			}
			writeLeasePolicy(t, path, next)
		})
		denied("operator", action, rev, raw, 401)
		writeLeasePolicy(t, path, original)
	}
	id := subjectID(t, s, "mcp-secondary")
	cmd := assignmentCommand{Action: "assign", Assignee: "local-admin", Reference: "local-assignment", Due: time.Now().UTC().Add(time.Hour)}
	if r := protectedRequest(h, tokens["admin"], "POST", "/api/cases/"+id+"/handoff", string(ticketJSON(t, cmd))); r.Code != 200 {
		t.Fatal(r.Body)
	}
	denied("operator", "queue", rev, raw, 403)
	denied("operator", "handoff", rev, raw, 403)
	denied("reviewer", "queue", other, raw, 409)
	original.Scope.TenantID = "different-tenant"
	writeLeasePolicy(t, path, original)
	outside, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer outside.close()
	if outside.attachTicketQueue(dir) == nil || outside.ticketQueue != nil {
		t.Fatal("cross-tenant queue attached")
	}
}

func TestTicketWorkspaceHoldsAndRecurrence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	freshLocalQueue(t, dir, false)
	s, h := ticketDesk(t, dir, "", "")
	defer s.close()
	raw := ticketGet(t, h, "template/default")
	hold := func(input []byte, state string) ticketQueueResponse {
		t.Helper()
		rev := currentRevision(t, h, "", input)
		result := readTicketQueue(t, h, "", rev, input)
		if result.CanExport || result.State != state || queuePost(h, "", "handoff", rev, input).Code != 409 {
			t.Fatal("unexpected transfer enabled", state, result)
		}
		return result
	}
	if initial := hold(raw, "changed"); len(initial.Rows) != 3 || initial.Rows[0].State != "hold_evidence" {
		t.Fatal("substituted sample evidence for the empty workspace")
	}
	if request(h, "POST", "/api/advisories/sample/discovery").Code != 200 {
		t.Fatal("discovery")
	}
	hold(raw, "changed")
	if request(h, "POST", "/api/advisories/sample/upgrade").Code != 200 {
		t.Fatal("upgrade")
	}
	for _, name := range []string{"revoked", "expired", "moved", "stale-plan"} {
		if result := hold(ticketGet(t, h, "template/"+name), "blocked"); len(result.Rows) != 0 {
			t.Fatal("disclosed blocked rows")
		}
	}
	for _, name := range []string{"missing", "missing-readback", "late", "duplicate", "conflict"} {
		hold(ticketGet(t, h, "template/"+name), "different_exchange")
	}
	hold(ticketGet(t, h, "template/paired"), "hold_plan")
	rev := currentRevision(t, h, "", raw)
	stageHandoff(t, dir, downloadHandoff(t, h, "", rev, raw), "live")
	approval, err := os.ReadFile(filepath.Join("..", "..", "..", "cmd", "ticket-queue", "testdata", "secondary.json"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := ticket.ParseQueueApproval(approval)
	if err != nil {
		t.Fatal(err)
	}
	useQueue(t, dir, func(q *ticket.Queue) error {
		if err := q.Approve(queueClock(11), a); err != nil {
			return err
		}
		return q.Send(queueClock(12), "both", 2, "")
	})
	live := readTicketQueue(t, h, "", rev, raw)
	if live.Rows[0].Receipt == "" || live.Rows[1].Receipt == "" {
		t.Fatal("missing initial deliveries")
	}
	if request(h, "POST", "/api/advisories/sample/rollback").Code != 200 {
		t.Fatal("rollback")
	}
	for _, action := range []string{"queue", "handoff"} {
		if queuePost(h, "", action, rev, raw).Code != 409 {
			t.Fatal("old workspace view stayed valid", action)
		}
	}
	current := hold(raw, "changed")
	if current.Rows[0].State != "hold_plan" || current.Rows[0].Receipt != "" || current.Rows[1] != live.Rows[1] ||
		current.Rows[2].State != "hold_evidence" || currentTicket(t, s, h, raw).Summary.Reopened != 1 {
		t.Fatal("a recurrence inherited a receipt or erased a neighboring deployment", current)
	}
}

func TestTicketWorkspaceMissingOrReplacedStores(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "queue")
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	if s.attachTicketQueue(dir) == nil {
		t.Fatal("attached missing queue")
	}
	h := s.handler(localHost)
	raw := ticketGet(t, h, "template/default")
	check := func(state string) {
		t.Helper()
		rev := currentRevision(t, h, "", raw)
		got := readTicketQueue(t, h, "", rev, raw)
		if got.State != state || got.CanExport || len(got.Rows) > 0 || queuePost(h, "", "handoff", rev, raw).Code != 409 {
			t.Fatal("unavailable queue not held", state, got)
		}
	}
	check("unregistered")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("reader initialized a directory")
	}
	freshLocalQueue(t, dir, false)
	check("unregistered")
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, h = ticketDesk(t, dir, "", "")
	defer s.close()
	if request(h, "POST", "/api/advisories/sample/upgrade").Code != 200 {
		t.Fatal("upgrade")
	}
	rev := currentRevision(t, h, "", raw)
	_ = downloadHandoff(t, h, "", rev, raw)
	writer, err := ticket.OpenQueue(dir)
	if err != nil {
		t.Fatal(err)
	}
	check("unavailable")
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	receiver := filepath.Join(dir, "receiver.db")
	moved := filepath.Join(base, "offline.db")
	if err = os.Rename(receiver, moved); err != nil {
		t.Fatal(err)
	}
	check("unavailable")
	if _, err = os.Stat(receiver); !os.IsNotExist(err) {
		t.Fatal("reader recreated receiver")
	}
	if err = os.Rename(moved, receiver); err != nil {
		t.Fatal(err)
	}
	_ = downloadHandoff(t, h, "", rev, raw)
	if err = os.Rename(dir, filepath.Join(base, "previous")); err != nil {
		t.Fatal(err)
	}
	freshLocalQueue(t, dir, false)
	check("unavailable")
}

func TestTicketWorkspaceDisabledAndIsolated(t *testing.T) {
	h := InteractiveHandler(localHost)
	raw := ticketGet(t, h, "template/default")
	if got := queuePost(h, "", "current", "", raw); got.Code != 200 || got.Header().Get(ticketRevisionHeader) != "" {
		t.Fatal("ordinary startup was changed")
	}
	for _, route := range []string{"queue", "handoff"} {
		if queuePost(h, "", route, "unused", raw).Code != 404 || queuePost(Workspace{}.Handler(localHost), "", route, "unused", raw).Code != 404 {
			t.Fatal("unregistered operation exposed")
		}
	}
	dir := filepath.Join(t.TempDir(), "queue")
	freshLocalQueue(t, dir, true)
	s, h := ticketDesk(t, dir, "", "")
	defer s.close()
	example := request(h, http.MethodGet, ticketAPI+"example/default")
	if example.Header().Get(ticketRevisionHeader) != "" || queuePost(h, "", "handoff", "", raw).Code != 409 {
		t.Fatal("independent example supplied an active view")
	}
	if request(h, "POST", "/api/advisories/sample/upgrade").Code != 200 {
		t.Fatal("upgrade")
	}
	rev := currentRevision(t, h, "", raw)
	if got := readTicketQueue(t, h, "", rev, raw); !got.CanExport || got.Rows[0].State != "ready" || got.Rows[1].State != "hold_ownership" || got.Rows[2].State != "hold_evidence" {
		t.Fatal("missing registration was promoted", got)
	}
	var ref ticket.WorkspaceHandoff
	if json.Unmarshal(downloadHandoff(t, h, "", rev, raw), &ref) != nil || len(ref.Items) != 3 {
		t.Fatal("wrong handoff shape")
	}
}
