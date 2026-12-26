package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	tailReaders  = 20
	tailRequests = 5 * tailReaders
)

type tailSample struct {
	Affected  int                  `json:"affected_tasks"`
	Reopen    bool                 `json:"reopened"`
	Go        string               `json:"go"`
	Procs     int                  `json:"gomaxprocs"`
	Workers   int                  `json:"workers"`
	Size      int64                `json:"database_bytes"`
	Open      time.Duration        `json:"open_ns"`
	Wall      time.Duration        `json:"wall_ns"`
	EndToEnd  time.Duration        `json:"open_through_completion_ns"`
	Allocated uint64               `json:"mean_alloc_bytes"`
	Digest    string               `json:"pages_sha256"`
	Total     []time.Duration      `json:"total_ns"`
	Timing    []stream.QueryTiming `json:"queries"`
}

func tailTask(slot int) int { return (slot + 3*(slot/tailReaders)) % tailReaders }

// This small, opt-in experiment constructs its own stores. It never accepts an
// existing source database and never times the full-replay oracle as a query.
func TestMeasureRefundTailSample(t *testing.T) {
	out := os.Getenv("CATCHCLAW_REFUND_TAIL_SAMPLE")
	if out == "" {
		t.Skip("choose a new file for the small synthetic measurements")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("sample destination must be unused")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var samples []tailSample
	for _, affected := range []int{4, 20} {
		dir := t.TempDir()
		path := filepath.Join(dir, "sample.db")
		buildTailFixture(t, path, affected)
		// Each child starts without a query cache. The second reader reopens
		// the same file. The OS and device caches are not flushed.
		for _, reopen := range []bool{false, true} {
			file := filepath.Join(dir, fmt.Sprintf("sample-%t.json", reopen))
			cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestReadRefundTailSample$", "-test.v")
			cmd.Env = append(os.Environ(), "CATCHCLAW_TAIL_CHILD="+file, "CATCHCLAW_TAIL_AFFECTED="+strconv.Itoa(affected))
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("small reader: %v: %s", err, output)
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var sample tailSample
			if err := json.Unmarshal(raw, &sample); err != nil {
				t.Fatal(err)
			}
			sample.Reopen = reopen
			samples = append(samples, sample)
		}
		want := tailReplayDigest(t, path)
		for _, sample := range samples[len(samples)-2:] {
			if sample.Digest != want {
				t.Fatalf("%d affected tasks, reopen=%t: response differs from original event replay", affected, sample.Reopen)
			}
			sorted := slices.Clone(sample.Total)
			slices.Sort(sorted)
			t.Logf("affected=%d reopened=%t full_replays=%d p95_ms=%.3f pages_sha256=%s", affected, sample.Reopen, tailReaders, ms(sorted[94]), sample.Digest)
		}
	}
	writeTailSample(t, out, samples)
}

func buildTailFixture(t *testing.T, path string, affected int) {
	t.Helper()
	_, policy := readRefundPolicy(t)
	at := historyTime("10:10:00")
	store, err := stream.Open(path, policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, source := range []string{"directory", "approved-tasks", "effective-permissions"} {
		appendRefund(t, store, source, refundFixture(t, source))
	}
	packets := scaleFacts(0, tailReaders)
	for i, source := range []string{"task-instances", "business-approvals", "tool-runtime", "business-ledger"} {
		appendRefund(t, store, source, refundExport(t, policy, source, "draft-"+source, at, packets[i]))
	}
	if _, err := store.BuildTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Keep the tail at 25 batches with four late revocations each. Unrelated
	// approvals remain part of coverage even when they do not touch our roots.
	for i := range 25 {
		var records []any
		for j := range 4 {
			id := i*4 + j
			if id >= affected {
				id += 1000
			}
			task := scaleTask(id)
			records = append(records, map[string]any{"event_id": task + "/revoked", "task_id": task, "authorization_id": task + "/approval", "decision": "revoked", "fields": nil, "observed_at": historyTime("10:00:30")})
		}
		appendRefund(t, store, "business-approvals", refundExport(t, policy, "business-approvals", fmt.Sprintf("draft-late-%02d", i), at, records))
	}
}

func writeTailSample(t *testing.T, path string, value any) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(f).Encode(value); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func tailDigest(hashes [tailRequests][sha256.Size]byte) string {
	h := sha256.New()
	for i := range hashes {
		_, _ = h.Write(hashes[i][:])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func tailReplayDigest(t *testing.T, path string) string {
	t.Helper()
	_, policy := readRefundPolicy(t)
	at := historyTime("10:10:00")
	reader, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var hashes [tailRequests][sha256.Size]byte
	for id := range tailReaders {
		var timing stream.QueryTiming
		got, err := reader.QueryWithOptions(t.Context(), scaleTask(id), at, at, stream.QueryOptions{EventOnly: true, CompareFull: true, Timing: &timing})
		if err != nil || !got.ComparedFullReplay || timing.Path != "event" {
			t.Fatalf("event replay %d: %v", id, err)
		}
		page, err := got.FirstPage()
		if err != nil {
			t.Fatal(err)
		}
		want, err := evidence.HashValue(got.Report)
		if err != nil || page.FullReportDigest != want {
			t.Fatalf("original canonical digest mismatch for task %d: %v", id, err)
		}
		page.ComparedFullReplay = false
		raw, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		hashes[id] = sha256.Sum256(raw)
	}
	for slot := tailReaders; slot < tailRequests; slot++ {
		hashes[slot] = hashes[tailTask(slot)]
	}
	return tailDigest(hashes)
}

func TestReadRefundTailSample(t *testing.T) {
	out := os.Getenv("CATCHCLAW_TAIL_CHILD")
	if out == "" {
		t.Skip("invoked by TestMeasureRefundTailSample")
	}
	path := filepath.Join(filepath.Dir(out), "sample.db")
	affected, err := strconv.Atoi(os.Getenv("CATCHCLAW_TAIL_AFFECTED"))
	if err != nil || (affected != 4 && affected != tailReaders) {
		t.Fatal("unexpected task set")
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() > 64<<20 {
		t.Fatal("expected a dedicated small store")
	}
	_, policy := readRefundPolicy(t)
	at := historyTime("10:10:00")
	data := tailSample{Affected: affected, Go: runtime.Version(), Procs: runtime.GOMAXPROCS(0), Workers: tailReaders, Size: info.Size(), Total: make([]time.Duration, tailRequests), Timing: make([]stream.QueryTiming, tailRequests)}
	var hashes [tailRequests][sha256.Size]byte
	var ready, done sync.WaitGroup
	gate := make(chan struct{})
	errs := make([]error, tailReaders)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	reader, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	data.Open = time.Since(start)
	read := func(slot int) error {
		id := tailTask(slot)
		timing := &data.Timing[slot]
		begin := time.Now()
		var page stream.Page
		var err error
		options := stream.QueryOptions{Timing: timing}
		// The same small fixture can run against the previous reader.
		if optimized, ok := any(reader).(interface {
			PageWithReuse(context.Context, string, time.Time, time.Time, stream.QueryOptions) (stream.Page, error)
		}); ok {
			page, err = optimized.PageWithReuse(t.Context(), scaleTask(id), at, at, options)
		} else {
			var got stream.Snapshot
			got, err = reader.QueryWithOptions(t.Context(), scaleTask(id), at, at, options)
			if err == nil {
				page, err = got.FirstPage()
			}
		}
		if err != nil {
			return err
		}
		raw, err := json.Marshal(page)
		data.Total[slot] = time.Since(begin)
		if err != nil {
			return err
		}
		path := "block"
		if id < affected {
			path = "tail"
		}
		if page.Generation != 32 || page.RootTaskID != scaleTask(id) || page.Decision != "violated" || page.TransactionCount != 32 || len(page.Evidence) != 50 ||
			page.GrossMinor == nil || *page.GrossMinor != 3200 || !page.MoreEvidence || timing.Path != path ||
			(id < affected) != slices.Contains(page.ReasonCodes, "authorization_revoked_at_attempt") {
			return fmt.Errorf("invalid page or path at slot %d: %s", slot, timing.Path)
		}
		hashes[slot] = sha256.Sum256(raw)
		return nil
	}
	ready.Add(tailReaders)
	for worker := range tailReaders {
		done.Go(func() {
			ready.Done()
			<-gate
			for slot := worker; slot < tailRequests; slot += tailReaders {
				if err := read(slot); err != nil {
					errs[worker] = err
					return
				}
			}
		})
	}
	ready.Wait()
	begin := time.Now()
	close(gate)
	done.Wait()
	data.Wall = time.Since(begin)
	data.EndToEnd = time.Since(start)
	runtime.ReadMemStats(&after)
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	data.Allocated = (after.TotalAlloc - before.TotalAlloc) / tailRequests
	data.Digest = tailDigest(hashes)
	writeTailSample(t, out, data)
}
