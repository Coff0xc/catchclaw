package stream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// Observe a real command's output in its parent. Do not embed bytes.Buffer:
// its ReadFrom would allow a pipe copy to bypass the first-write timestamp.
type operatorPipe struct {
	data        bytes.Buffer
	start       time.Time
	first, last time.Duration
}

func (p *operatorPipe) Write(chunk []byte) (int, error) {
	if len(chunk) == 0 {
		return 0, nil
	}
	if p.data.Len()+len(chunk) > 16<<20 {
		return 0, errors.New("oversized CLI output")
	}
	if p.data.Len() == 0 {
		p.first = time.Since(p.start)
	}
	n, err := p.data.Write(chunk)
	p.last = time.Since(p.start)
	return n, err
}

type operatorTimes struct {
	WriterOpen, Rewrite, WriterClose time.Duration
	Launch, First, Last, Done        time.Duration
}

// One closed working file per invocation. The caller creates and removes
// that file. No source path, bucket name or policy is accepted from a task.
func runOperatorTrial(t *testing.T, program, dir, db, prefix string, pack bool, expected []byte) operatorTimes {
	t.Helper()
	var sample operatorTimes
	var pipe operatorPipe
	var stderr bytes.Buffer
	start := time.Now()
	if pack {
		writer := layoutFixture(t, db, true)
		opened := time.Now()
		rewriteErr := packDirectories(t.Context(), writer)
		committed := time.Now()
		closeErr := writer.Close()
		sample.WriterOpen = opened.Sub(start)
		sample.Rewrite = committed.Sub(opened)
		sample.WriterClose = time.Since(committed)
		if err := errors.Join(rewriteErr, closeErr); err != nil {
			t.Fatal(err)
		}
	}
	pipe.start = start
	cmd := exec.CommandContext(t.Context(), program, "risk", "stream", "--db", db,
		"--policy", filepath.Join(dir, "policy.json"), "--region", "eu-demo", "--environment", "prod-sim", "--connector", "refund-shared",
		"--at", "2026-12-20T10:10:00Z", "--known-at", "2026-12-20T10:11:00Z",
		"--tasks", prefix+"-tasks.json", "--workers", "20", "--checked-digest")
	cmd.Stdout, cmd.Stderr = &pipe, &stderr
	sample.Launch = time.Since(start)
	err := cmd.Run()
	sample.Done = time.Since(start)
	sample.First, sample.Last = pipe.first, pipe.last
	if err != nil || stderr.Len() != 0 || !bytes.Equal(pipe.data.Bytes(), expected) ||
		sample.First < sample.Launch || sample.Last < sample.First || sample.Done < sample.Last {
		t.Fatalf("native command mismatch: %v (%d/%d bytes) %.240s", err, pipe.data.Len(), len(expected), stderr.String())
	}
	return sample
}

func operatorSetup(t *testing.T, root string) (string, string) {
	t.Helper()
	inputs := filepath.Join(root, "inputs")
	program := filepath.Join(root, "catchclaw.exe")
	for _, args := range [][]string{
		{"test", "-mod=readonly", "-count=1", "-run", "^TestRefundOperatorInputs$", "./internal/cli", "-args", "--", "operator-fixtures", inputs},
		{"build", "-mod=readonly", "-buildvcs=false", "-o", program, "."},
	} {
		cmd := exec.CommandContext(t.Context(), "go", args...)
		cmd.Dir = filepath.Join("..", "..", "..")
		cmd.Env = append(os.Environ(), "GOPROXY=off")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("local fixture or build failed: %v %.1000s", err, out)
		}
	}
	return inputs, program
}

type operatorLayout struct {
	Proof directoryProof
	Tx    int
	Leaf  [3]int
}

func readOperatorLayout(t *testing.T, path string) operatorLayout {
	t.Helper()
	store := layoutFixture(t, path, false)
	defer store.Close()
	var layout operatorLayout
	layout.Proof, layout.Tx = directoryState(t, store)
	if err := store.db.View(func(tx *bolt.Tx) error {
		for i, key := range [][]byte{runsBucket, timeBucket, taskDirectory} {
			layout.Leaf[i] = tx.Bucket(key).Stats().LeafPageN
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return layout
}

// Probe the smallest positive adjacent monotonic interval we actually saw.
// A nanosecond field does not mean a one-nanosecond physical clock.
func sampleOperatorClock(ctx context.Context) (time.Duration, int) {
	var least time.Duration
	var zeros int
	prev := time.Now()
	for i, positive := 0, 0; i < 1<<20 && positive < 32; i++ {
		if i%4096 == 0 && ctx.Err() != nil {
			break
		}
		now := time.Now()
		delta := now.Sub(prev)
		prev = now
		if delta == 0 {
			zeros++
			continue
		}
		positive++
		if least == 0 || delta < least {
			least = delta
		}
	}
	return least, zeros
}

func TestRefundOperatorWait(t *testing.T) {
	mode := os.Getenv("CATCHCLAW_REFUND_OPERATOR_WAIT")
	if mode != "1" && mode != "check" {
		t.Skip("explicit local fixture and native executable study only")
	}
	root := t.TempDir()
	inputs, program := operatorSetup(t, root)
	if mode == "check" {
		// Exercise the native process and fail closed on a mistyped argument
		// without reporting timings or starting a comparison.
		for _, base := range []string{"428", "3007"} {
			dir := filepath.Join(inputs, base)
			prefix := filepath.Join(dir, "20")
			want, err := os.ReadFile(prefix + "-expected.json")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "source.db")
			original := readOperatorLayout(t, path)
			runOperatorTrial(t, program, dir, path, prefix, false, want)
			runOperatorTrial(t, program, dir, path, prefix, true, want)
			if original.Proof != readOperatorLayout(t, path).Proof {
				t.Fatal("fixture changed")
			}
		}
		return
	}
	step, zeros := sampleOperatorClock(t.Context())
	t.Logf("go=%s os=%s arch=%s procs=%d clock_min_observed_ns=%d zero_intervals=%d",
		runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0), step, zeros)
	for _, base := range []int{428, 3007} {
		dir := filepath.Join(inputs, strconv.Itoa(base))
		source := filepath.Join(dir, "source.db")
		info, err := os.Stat(source)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<20 {
			t.Fatal("invalid temporary fixture", err)
		}
		raw, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		before := readOperatorLayout(t, source)
		if before.Proof.Base != uint64(base) || before.Proof.Generation != uint64(base+1) {
			t.Fatal("wrong fixture generation")
		}
		t.Logf("base=%d source_bytes=%d rows=%v original_leaves=%v proof=%x", base, len(raw), before.Proof.Rows, before.Leaf, before.Proof.Digest)
		for _, n := range []int{20, 500} {
			prefix := filepath.Join(dir, strconv.Itoa(n))
			expected, err := os.ReadFile(prefix + "-expected.json")
			if err != nil || len(expected) == 0 {
				t.Fatal("missing expected pages", err)
			}
			t.Logf("base=%d tasks=%d bytes=%d response=%s", base, n, len(expected), evidence.HashBytes(expected))
			for i, arm := range "ABBAABBA" {
				path := filepath.Join(root, fmt.Sprintf("trial-%d-%d-%d.db", base, n, i))
				copyStart := time.Now()
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				copyElapsed := time.Since(copyStart)
				sample := runOperatorTrial(t, program, dir, path, prefix, arm == 'B', expected)
				after := readOperatorLayout(t, path)
				wantTx := before.Tx
				if arm == 'B' {
					wantTx++
				}
				if after.Tx != wantTx || after.Proof != before.Proof {
					t.Fatal("layout changed generations or evidence")
				}
				times, err := json.Marshal(sample)
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("base=%d tasks=%d trial=%d arm=%c copy_ns=%d leaves=%v elapsed_ns=%s", base, n, i+1, arm, copyElapsed, after.Leaf, times)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
