//go:build reviewintegration

package feedsync

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A fresh process must enforce the operator's binding and the persisted
// authority floor. The executable and all files belong to this test.
func TestNativeWorkloadReceiver(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	binary := filepath.Join(t.TempDir(), "ingress-sync.exe")
	build := exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", binary, "../../../cmd/ingress-sync")
	build.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOWORK=off")
	if err := build.Run(); err != nil {
		t.Fatalf("build: %v", err)
	}
	f := newLeaseFixture(t)
	path := filepath.Join(t.TempDir(), "contract.json")
	if err := os.WriteFile(path, part(t, "complete", "contract"), 0600); err != nil {
		t.Fatal(err)
	}
	plain := t.TempDir()
	count := 0
	execute := func(state, scenario, mode, want string) []byte {
		t.Helper()
		args := []string{"--state", state, "--contract", path, "--input", "-", "--at", "2026-12-20T12:06:00Z", "--known-at", "2026-12-20T12:07:00Z"}
		if mode != "plain" {
			args = append(args, "--workload", f.dir)
		}
		if mode == "status" {
			args = append(args, "--status-only")
		}
		var out, log bytes.Buffer
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Stdin = bytes.NewReader(part(t, scenario, "delivery"))
		cmd.Stdout, cmd.Stderr = &out, &log
		err := cmd.Run()
		count++
		if (err == nil) != (want == "reported") || (err == nil) != (out.Len() != 0) {
			t.Fatalf("process %d unexpected outcome %v", count, err)
		}
		f.verifyPrivate(t, out.Bytes())
		f.verifyPrivate(t, log.Bytes())
		if mode != "plain" {
			var event WorkloadEvent
			if json.NewDecoder(&log).Decode(&event) != nil || event.Outcome != want || (event.Action == "ingress.status") != (mode == "status") {
				t.Fatalf("process %d missing %s event", count, want)
			}
		}
		return out.Bytes()
	}
	ref := execute(plain, "complete", "plain", "reported")
	execute(f.state, "interrupted", "receive", "reported")
	execute(f.state, "resume", "plain", "denied")
	prev := *f
	f.rotate(t)
	f.write(t, "lease.json", mustRaw(t, signForTest(t, prev.grant, prev.key)))
	execute(f.state, "resume", "receive", "denied")
	f.issue(t)
	if !bytes.Equal(ref, execute(f.state, "resume", "receive", "reported")) {
		t.Fatal("resumed report differs from original CLI")
	}
	f.active.Generation++
	f.grant.Action = "ingress.status"
	f.issue(t)
	execute(f.state, "status", "receive", "denied")
	execute(f.state, "complete", "status", "denied")
	if !bytes.Equal(ref, execute(f.state, "status", "status", "reported")) {
		t.Fatal("read-only result differs")
	}
	prev = *f
	f.active.Generation++
	f.active.Active = false
	f.issue(t)
	execute(f.state, "status", "status", "withdrawn")
	prev.issue(t)
	execute(f.state, "status", "status", "denied")
	f.active.Generation++
	f.active.Active = true
	f.issue(t)
	if !bytes.Equal(ref, execute(f.state, "status", "status", "reported")) {
		t.Fatal("approved recovery changed the report")
	}
	if len(f.journal(t).receipts) != 8 {
		t.Fatal("repeated delivery after restart")
	}
	t.Logf("%d independent processes, %d report bytes, no protected output on denial", count, len(ref))
}
