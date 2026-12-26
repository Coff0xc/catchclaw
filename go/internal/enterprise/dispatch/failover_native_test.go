//go:build reviewintegration

package dispatch

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// Run the same test binary in the drill's empty working directory. The
// child must read the previous transaction and receives no queue snapshot.
func TestFailoverNativeRestart(t *testing.T) {
	const child = "CATCHCLAW_DISPATCH_TEST_CHILD"
	first := Command{Action: "manual", RequestID: "manual-1"}
	if os.Getenv(child) == "1" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		d := &drill{}
		d.nominate("worker-b", 2, 1, wall.Add(2*time.Second))
		d.host, err = OpenFailover("exercise.db", raw, d.supervise)
		if err != nil {
			t.Fatal(err)
		}
		b, h := d.acquire(t)
		if h.Pending.RequestID != first.RequestID || h.Pending.StartedTerm != 1 || h.Snapshot.Round != 0 {
			t.Fatal("lost pending command")
		}
		s := deliver(t, b, first)
		cmd, ok := ExampleReceipt(s)
		if !ok {
			t.Fatal("no eligible task")
		}
		cmd.RequestID = "receipt-1"
		deliver(t, b, cmd)
		if err := d.host.Close(); err != nil {
			t.Fatal(err)
		}
		return
	}
	d := newDrill(t)
	a, _ := d.acquire(t)
	if _, err := a.Prepare(first); err != nil {
		t.Fatal(err)
	}
	if err := d.host.Close(); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestFailoverNativeRestart$")
	cmd.Dir = filepath.Dir(d.path)
	cmd.Stdin = bytes.NewReader(d.material)
	cmd.Env = append(os.Environ(), child+"=1")
	start := time.Now()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("local child: %v %s", err, out)
	}
	d.nominate("worker-a", 3, 1, wall.Add(3*time.Second))
	d.host, err = OpenFailover(d.path, d.material, d.supervise)
	if err != nil {
		t.Fatal(err)
	}
	a, h := d.acquire(t)
	elapsed := time.Since(start)
	if h.Pending.Serial != 0 || h.Last.RequestID != "receipt-1" || h.Last.CompletedBy != "worker-b" ||
		h.Snapshot.Round != 1 || count(h.Snapshot.Events, "receipt_accepted") != 1 || h.Snapshot.Coverage.Verified != 5 {
		t.Fatal("subprocess result missing or duplicated")
	}
	if got := deliver(t, a, first); !reflect.DeepEqual(got, h.Snapshot) {
		t.Fatal("replaying original command duplicated publication")
	}
	t.Logf("native child + reopen + acquire=%s rounds=%d events=%d", elapsed, h.Snapshot.Round, h.Checkpoint.Sequence)
}
