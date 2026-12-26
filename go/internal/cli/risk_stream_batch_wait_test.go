package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

// The native command buffers the entire authorized array. A query timer
// inside a worker is not the interval a caller spends waiting on the pipe.
type batchWait struct {
	Round    int           `json:"round"`
	Seed     uint64        `json:"seed"`
	Mode     string        `json:"mode"`
	Restart  bool          `json:"restart"`
	First    time.Duration `json:"first_ns"`
	Complete time.Duration `json:"complete_ns"`
	Exit     time.Duration `json:"exit_ns"`
	Verified time.Duration `json:"verified_ns"`
	Bytes    int           `json:"bytes"`
	Changed  int           `json:"changed"`
	Pages    string        `json:"pages_sha256"`
	Output   string        `json:"output_sha256"`
}

type batchPipe struct {
	data            bytes.Buffer
	start           time.Time
	first, complete time.Duration
}

func (p *batchPipe) Write(data []byte) (int, error) {
	if len(data) > maxRefundBatchOutput-p.data.Len() {
		return 0, errors.New("oversized batch output")
	}
	if len(data) > 0 && p.data.Len() == 0 {
		p.first = time.Since(p.start)
	}
	n, err := p.data.Write(data)
	p.complete = time.Since(p.start)
	return n, err
}

func batchWaitMode(mode string) []string {
	switch mode {
	case "checked":
		return []string{"--checked-digest"}
	case "reuse":
		return []string{"--reuse-tail"}
	case "loaded":
		return []string{"--reuse-tail", "--preload-task-index-mib", "80"}
	case "prepared":
		return []string{"--reuse-tail", "--preload-task-index-mib", "80", "--prepare-dynamic"}
	}
	return nil
}

func batchWaitReference(t *testing.T, round int) checkpointSamples {
	t.Helper()
	if round < 1 || round > 3 {
		t.Fatal("unexpected workload")
	}
	path := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks", fmt.Sprintf("refund-phases-checked%d-fresh.json", round))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ref checkpointSamples
	if err := json.Unmarshal(raw, &ref); err != nil {
		t.Fatal(err)
	}
	if ref.Visibility != "fixed" || ref.Workers != 20 || len(ref.Tasks) != 500 ||
		!slices.Equal(ref.Tasks, refundPhaseTasks(ref.Seed)[:500]) || len(ref.ResponseDigest) != 64 {
		t.Fatal("expected the fixed 500-task phase workload")
	}
	return ref
}

// Keep every byte and each task in the order supplied to the native command.
// Compare against the independently recorded sequence of page digests.
func (m *batchWait) checkPages(t *testing.T, raw []byte, ref checkpointSamples) {
	t.Helper()
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil || len(items) != len(ref.Tasks) {
		t.Fatal("expected a complete JSON array", len(items), err)
	}
	at := historyTime("10:10:00")
	h := sha256.New()
	for i, item := range items {
		number := ref.Tasks[i]
		var page stream.Page
		if err := json.Unmarshal(item, &page); err != nil {
			t.Fatal(err)
		}
		changed := number%mixedStride == 0
		if page.RootTaskID != scaleTask(number) || !page.At.Equal(at) || !page.KnownAt.Equal(at) ||
			page.Generation != mixedBase+mixedWrites || page.TransactionCount != 32 || page.GrossMinor == nil ||
			*page.GrossMinor != 3200 || page.Decision != "violated" || !page.MoreEvidence || len(page.Evidence) != 50 ||
			page.ComparedFullReplay || slices.Contains(page.ReasonCodes, "authorization_revoked_at_attempt") != changed {
			t.Fatalf("unexpected task at position %d", i)
		}
		if changed {
			m.Changed++
		}
		hash := sha256.Sum256(item)
		_, _ = h.Write(hash[:])
	}
	m.Pages = fmt.Sprintf("%x", h.Sum(nil))
	m.Output = fmt.Sprintf("%x", sha256.Sum256(raw))
	m.Bytes = len(raw)
	want, err := json.Marshal(items)
	if err != nil || !bytes.Equal(raw, append(want, '\n')) || m.Pages != ref.ResponseDigest {
		t.Fatal("array framing or ordered page mismatch", err)
	}
}

// Opt in only from an isolated test build. The CLI sits beside the test
// executable. The caller supplies a single closed synthetic copy and owns
// cleanup. The helper never opens the original database or writes the copy.
func TestMeasureRefundBatchWait(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_BATCH_COPY")
	if path == "" {
		t.Skip("select one disposable synthetic copy")
	}
	mode := os.Getenv("CATCHCLAW_REFUND_BATCH_MODE")
	round, err := strconv.Atoi(os.Getenv("CATCHCLAW_REFUND_BATCH_ROUND"))
	if err != nil || batchWaitMode(mode) == nil || runtime.GOMAXPROCS(0) != 16 {
		t.Fatal("choose the recorded comparison settings")
	}
	ref := batchWaitReference(t, round)
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() != ref.Size || filepath.Base(path) != "batch-copy.db" {
		t.Fatal("expected the closed synthetic copy", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(filepath.Dir(exe), "batch-reader.exe")
	ids := make([]string, len(ref.Tasks))
	for i, n := range ref.Tasks {
		ids[i] = scaleTask(n)
	}
	f := newRefundBatchFiles(t, ids)
	f.db = path
	args := append([]string{"risk"}, f.common()...)
	args = append(args, "--tasks", f.tasks, "--workers", "20", "--known-at", refundBatchCutoff)
	args = append(args, batchWaitMode(mode)...)
	var first []byte
	for _, restart := range []bool{false, true} {
		sample := batchWait{Mode: mode, Round: round, Seed: ref.Seed, Restart: restart}
		var pipe batchPipe
		var stderr bytes.Buffer
		cmd := exec.CommandContext(t.Context(), program, args...)
		cmd.Stdout, cmd.Stderr = &pipe, &stderr
		pipe.start = time.Now()
		err = cmd.Run()
		sample.Exit = time.Since(pipe.start)
		sample.First, sample.Complete = pipe.first, pipe.complete
		if err != nil || stderr.Len() != 0 || sample.First <= 0 || sample.Complete < sample.First || sample.Exit < sample.Complete {
			t.Fatalf("batch failed: %v, %d bytes, %.200s", err, pipe.data.Len(), stderr.String())
		}
		raw := pipe.data.Bytes()
		sample.checkPages(t, raw, ref)
		if restart && !bytes.Equal(first, raw) {
			t.Fatal("restart output changed")
		}
		sample.Verified = time.Since(pipe.start)
		first = raw
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
			t.Fatal("unexpected change to the selected copy", err)
		}
		data, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("batch_wait=%s", data)
	}
}
