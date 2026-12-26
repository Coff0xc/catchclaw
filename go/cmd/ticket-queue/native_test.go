//go:build reviewintegration

package main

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

// Each invocation is a new OS process. No live service or receiver is used.
func TestNativeTicketQueue(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	dir := t.TempDir()
	exe := filepath.Join(dir, "ticket-queue.exe")
	state := filepath.Join(dir, "exercise")
	build := exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", exe, ".")
	build.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOWORK=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, output)
	}
	calls := 0
	runOnce := func(action string, second int, extra string, deny bool) []byte {
		t.Helper()
		calls++
		cmd := exec.CommandContext(ctx, exe, argsFor(state, action, second, extra)...)
		var out, log bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &log
		err := cmd.Run()
		if (err != nil) != deny || (out.Len() == 0) != deny {
			t.Fatalf("process %d %s: %v %s", calls, action, err, log.String())
		}
		return out.Bytes()
	}
	status := func(sent, recorded int) ticket.QueueView {
		t.Helper()
		var v ticket.QueueView
		if err := json.Unmarshal(runOnce("status", 0, "", false), &v); err != nil || v.Transfers != sent || v.Recorded != recorded {
			t.Fatalf("process %d: receipts %d/%d", calls, v.Transfers, v.Recorded)
		}
		return v
	}
	start := time.Now()
	runOnce("init", 0, "", false)
	runOnce("prepare", 0, "--limit 2", false)
	runOnce("approve", 10, "--approval testdata/live.json", false)
	runOnce("send", 11, "--request send-1 --stop before", false)
	status(0, 0)
	runOnce("send", 12, "--request send-1 --stop after", false)
	status(1, 0)
	runOnce("send", 13, "--request send-1", false)
	v := status(1, 1)
	runOnce("callback", 14, callback(v.Outbox[0], "reject"), false)
	runOnce("send", 15, "--request send-2", false)
	v = status(2, 2)
	if v.Outbox[1].Recipient != "backup-mcp-live" {
		t.Fatal("lost backup assignment")
	}
	runOnce("rollback", 16, "", false)
	runOnce("send", 17, "--request invalid", true)
	v = status(2, 2)
	if !v.Retired || v.Items[0].Review.State != "verified" || v.Items[1].Review.State != "affected" {
		t.Fatal("lost independent decisions")
	}
	t.Logf("processes=%d local transfers=%d recorded receipts=%d retained audit entries=%d elapsed=%s", calls, v.Transfers, v.Recorded, len(v.History), time.Since(start))
}
