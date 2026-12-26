//go:build reviewintegration

package workbench

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

// The HTTP calls go through the workbench's actual loopback handler without
// opening a socket. Every queue operation uses a fresh compiled OS process.
func TestNativeTicketWorkspace(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	temp := t.TempDir()
	queue, workspace := filepath.Join(temp, "queue"), filepath.Join(temp, "workspace")
	exe := filepath.Join(temp, "ticket-queue.exe")
	source := filepath.Join("..", "..", "..", "cmd", "ticket-queue")
	build := exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", exe, source)
	build.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOWORK=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %v %s", err, output)
	}
	calls := 0
	run := func(action string, second int, deny bool, options ...string) []byte {
		t.Helper()
		args := []string{"--state", queue, "--action", action}
		if second >= 0 {
			args = append(args, "--at", queueClock(second).Format(time.RFC3339))
		}
		cmd := exec.CommandContext(ctx, exe, append(args, options...)...)
		var output, log bytes.Buffer
		cmd.Stdout, cmd.Stderr = &output, &log
		err := cmd.Run()
		calls++
		if (err != nil) != deny || (output.Len() == 0) != deny {
			t.Fatal(action, calls, err, log.String())
		}
		return output.Bytes()
	}
	status := func(sent, recorded int) ticket.QueueView {
		t.Helper()
		var v ticket.QueueView
		if json.Unmarshal(run("status", -1, false), &v) != nil || v.Transfers != sent || v.Recorded != recorded {
			t.Fatal("receiver mismatch", v.Transfers, v.Recorded)
		}
		return v
	}
	started := time.Now()
	run("init", -1, false)
	s, h := ticketDesk(t, queue, workspace, "")
	defer func() {
		if s != nil {
			_ = s.close()
		}
	}()
	for _, stage := range []string{"discovery", "upgrade"} {
		if res := request(h, "POST", "/api/advisories/sample/"+stage); res.Code != 200 {
			t.Fatal(stage, res.Code)
		}
	}
	raw := ticketGet(t, h, "template/default")
	rev := currentRevision(t, h, "", raw)
	head := s.read().head
	file := filepath.Join(temp, "ticket handoff.json")
	save := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(file, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	download := downloadHandoff(t, h, "", rev, raw)
	var wrong ticket.WorkspaceHandoff
	if json.Unmarshal(download, &wrong) != nil || len(wrong.Items) != 3 {
		t.Fatal("bad reference shape")
	}
	wrong.Items[2] = wrong.Items[0]
	save(ticketJSON(t, wrong))
	run("prepare", 0, true, "--handoff", file, "--limit", "2")
	save(bytes.Replace(download, []byte(`"mode":`), []byte(`"approval":"self","mode":`), 1))
	run("prepare", 0, true, "--handoff", file)
	save(download)
	run("prepare", 0, true, "--handoff", file, "--scenario", "rollback")
	if v := status(0, 0); len(v.Items) != 0 || len(v.History) != 0 || !v.At.IsZero() {
		t.Fatal("failed preparation partially committed")
	}
	run("prepare", 0, false, "--handoff", file, "--limit", "2")
	run("prepare", 1, false, "--handoff", file, "--limit", "2")
	prepared := status(0, 0)
	if len(prepared.Items) != 3 || prepared.Items[0].Status != "pending_approval" ||
		prepared.Items[1].Status != "pending_approval" || prepared.Items[2].Status != "hold_evidence" {
		t.Fatal("unexpected batch")
	}
	// Neither a duplicate reference nor a Send before approval can deliver.
	run("send", 2, false, "--request", "before-approval")
	status(0, 0)
	run("approve", 10, false, "--approval", filepath.Join(source, "testdata", "secondary.json"))
	check := func(want string) ticket.LocalTransfer {
		t.Helper()
		v := readTicketQueue(t, h, "", rev, raw)
		if len(v.Rows) != 3 || v.Rows[1].State != want || v.Rows[1].Deployment != "mcp-secondary" ||
			v.Rows[0].State != "pending_approval" || v.Rows[2].State != "hold_evidence" {
			t.Fatal("unexpected workbench view", want, v)
		}
		return v.Rows[1]
	}
	check("approved")
	run("send", 11, false, "--request", "live-batch", "--stop", "before")
	check("reserved")
	status(0, 0)
	run("send", 12, false, "--request", "live-batch", "--stop", "after")
	if check("awaiting_reconciliation").Receipt != "" {
		t.Fatal("unconfirmed receipt disclosed")
	}
	status(1, 0)
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s = nil
	s, h = ticketDesk(t, queue, workspace, "")
	rev = currentRevision(t, h, "", raw)
	check("awaiting_reconciliation")
	run("reconcile", 13, false)
	run("send", 14, false, "--request", "live-batch")
	received := status(1, 1)
	if got := check("delivered"); got.Receipt != received.Outbox[0].ReceiptID || got.To != "owner" {
		t.Fatal(got)
	}
	if got := currentTicket(t, s, h, raw); got.Business != nil || got.Deployments[1].State != "affected" || s.read().head != head {
		t.Fatal("delivery amended the evidence")
	}
	run("revoke", 15, false, "--approval-id", "secondary-fix-1")
	if got := check("revoked"); got.Receipt != "" || got.Historical != 1 {
		t.Fatal(got)
	}
	run("rollback", 16, false)
	if got := readTicketQueue(t, h, "", rev, raw); got.State != "retired" || got.CanExport {
		t.Fatal("retired queue still available")
	}
	status(1, 1)
	if request(h, "POST", "/api/advisories/sample/rollback").Code != 200 ||
		queuePost(h, "", "handoff", rev, raw).Code != 409 {
		t.Fatal("old review authorized a recurrence")
	}
	t.Logf("queue processes=%d receipt counts=0/0,1/0,1/1; one workbench restart; retained checks=%d; elapsed=%s",
		calls, len(received.History), time.Since(started))
}
