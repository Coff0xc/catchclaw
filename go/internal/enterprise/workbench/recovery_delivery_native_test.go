package workbench

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Only this subprocess exercise is opt-in. The ordinary tests cover the
// entire state machine without depending on a compiler in the test runner.
func TestRecoveryDeliveryStandalone(t *testing.T) {
	if os.Getenv("CATCHCLAW_RESIDENCY_SMOKE") != "1" {
		t.Skip("enable locally built workbench and ticket-queue subprocesses")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	root := t.TempDir()
	source := filepath.Join("..", "..", "..", "cmd")
	build := func(name string) string {
		t.Helper()
		bin := filepath.Join(root, name+".exe")
		cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-o", bin, filepath.Join(source, name))
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOWORK=off", "GOTOOLCHAIN=local", "GOMAXPROCS=2")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v %.250s", name, err, out)
		}
		return bin
	}
	workbench, cli := build("catchclaw-workbench"), build("ticket-queue")
	queue := filepath.Join(root, "queue")
	calls := 0
	launch := func(binary string, args []string, success bool) []byte {
		t.Helper()
		var out, log bytes.Buffer
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Stdout, cmd.Stderr = &out, &log
		err := cmd.Run()
		calls++
		if (err == nil) != success || (out.Len() != 0) != success || success && log.Len() != 0 ||
			bytes.Contains(log.Bytes(), []byte(root)) || bytes.Contains(log.Bytes(), []byte("secondary-fix-1")) {
			t.Fatalf("unexpected offline process outcome %d, success=%t error=%v", calls, success, err)
		}
		return out.Bytes()
	}
	run := func(action string, second int, extra ...string) {
		t.Helper()
		args := []string{"--state", queue, "--action", action}
		if second >= 0 {
			args = append(args, "--at", queueClock(second).Format(time.RFC3339))
		}
		launch(cli, append(args, extra...), true)
	}
	status := func(sent, recorded int) {
		t.Helper()
		raw := launch(cli, []string{"--state", queue, "--action", "status"}, true)
		var v ticket.QueueView
		if json.Unmarshal(raw, &v) != nil || v.Transfers != sent || v.Recorded != recorded {
			t.Fatalf("expected %d/%d transfers and recorded receipts", sent, recorded)
		}
	}
	start := time.Now()
	run("init", -1)
	f := preparedDeliveryDesk(t, root, queue)
	absApproval, err := filepath.Abs(filepath.Join(source, "ticket-queue", "testdata", "secondary.json"))
	if err != nil {
		t.Fatal(err)
	}
	handoff := filepath.Join(root, "local handoff.json")
	if err := os.WriteFile(handoff, f.handoff, 0600); err != nil {
		t.Fatal(err)
	}
	recoverCall := func(args []string, ok bool) []byte {
		t.Helper()
		return launch(workbench, append([]string{"--recovery"}, args...), ok)
	}
	original := loadRecoveryBytes(t, f.source, localJournalFile)
	saved := parseAudit[recoveryReport](t, recoverCall(f.args("backup", f.source, f.backup, ""), true))
	backup := loadRecoveryBytes(t, f.backup, recoveryFile)
	if !saved.Verified || saved.Digest != evidence.HashBytes(backup) {
		t.Fatal("missing independent backup")
	}
	f.digest = saved.Digest
	run("prepare", 0, "--handoff", handoff, "--limit", "2")
	recoverCall(f.deliveryArgs(""), false)
	run("approve", 10, "--approval", absApproval)
	observe := func(expected string, counts ticket.DeliveryCounts) recoveryDelivery {
		t.Helper()
		before := f.pair(t)
		reply := recoverCall(f.deliveryArgs(expected), true)
		mark := parseAudit[recoveryDelivery](t, reply)
		if mark.Schema != deliverySchema || mark.PriorMatched != (expected != "") || !evidence.IsHash(mark.Digest) ||
			mark.Counts != counts || !reflect.DeepEqual(before, f.pair(t)) {
			t.Fatal("inspection changed the delivery or reported another state")
		}
		noRecoveryTarget(t, f.target)
		if err := os.WriteFile(f.prior, reply, 0600); err != nil {
			t.Fatal(err)
		}
		return mark
	}
	pending := ticket.DeliveryCounts{Pending: 1, Approval: 1, Evidence: 1}
	base := observe("", pending)
	run("send", 11, "--request", "one", "--stop", "before")
	status(0, 0)
	reserved := f.pair(t)
	pre := observe(base.Digest, pending)
	run("send", 12, "--request", "one", "--stop", "after")
	status(1, 0)
	lost := f.pair(t)
	seen := observe(pre.Digest, ticket.DeliveryCounts{Recorded: 1, Approval: 1, Evidence: 1})
	run("reconcile", 13)
	status(1, 1)
	delivered := ticket.DeliveryCounts{Confirmed: 1, Approval: 1, Evidence: 1}
	ack := observe(seen.Digest, delivered)
	run("send", 14, "--request", "one")
	status(1, 1)
	last := observe(ack.Digest, delivered)
	latest := f.pair(t)
	for _, pair := range []deliveryPair{reserved, lost, {lost.sender, latest.receiver}, {latest.sender, reserved.receiver}} {
		f.setPair(t, pair)
		recoverCall(f.deliveryArgs(last.Digest), false)
		if !reflect.DeepEqual(f.pair(t), pair) {
			t.Fatal("comparison attempted a repair")
		}
		noRecoveryTarget(t, f.target)
	}
	f.setPair(t, latest)
	if got := observe(last.Digest, delivered); !reflect.DeepEqual(got, last) {
		t.Fatal("restart changed the retained result")
	}
	run("revoke", 15, "--approval-id", "secondary-fix-1")
	recoverCall(f.deliveryArgs(last.Digest), false)
	anchored := f.deliveryArgs(last.Digest)
	anchored[0] = "restore"
	recoverCall(anchored, false)
	noRecoveryTarget(t, f.target)
	f.setPair(t, latest)
	loaded := parseAudit[recoveryReport](t, recoverCall(anchored, true))
	if !loaded.DeliveryAnchorMatched || loaded.Head != f.original.head || loaded.Sequence != f.original.sequence || loaded.SchedulerStarted {
		t.Fatal("native restore did not require the independent delivery anchor")
	}
	replayed := parseAudit[recoveryReport](t, recoverCall(f.args("backup", f.target, filepath.Join(root, "reopened"), ""), true))
	if replayed.DeliveryAnchorMatched || replayed.Digest != f.digest || !reflect.DeepEqual(latest, f.pair(t)) {
		t.Fatal("native restore changed durable delivery or workspace state")
	}
	if !bytes.Equal(original, loadRecoveryBytes(t, f.source, localJournalFile)) ||
		!bytes.Equal(backup, loadRecoveryBytes(t, f.backup, recoveryFile)) {
		t.Fatal("original workspace or snapshot changed")
	}
	t.Logf("native processes=%d, receiver/local=0/0 1/0 1/1 1/1, rollback rejections=4, withdrawn anchor rejected, restore and reopen matched, retained events=%d, elapsed=%s",
		calls, last.Position.Events, time.Since(start))
}
