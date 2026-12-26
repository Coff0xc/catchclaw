package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

const refundBatchCutoff = "2026-12-20T10:10:00Z"

type refundBatchFiles struct {
	db, policy, tasks string
}

func newRefundBatchFiles(t testing.TB, ids []string) refundBatchFiles {
	t.Helper()
	dir := t.TempDir()
	f := refundBatchFiles{filepath.Join(dir, "batch.db"), filepath.Join(dir, "policy.json"), filepath.Join(dir, "tasks.json")}
	raw, _ := readRefundPolicy(t)
	writeBatchFile(t, f.policy, raw)
	list, err := json.Marshal(ids)
	if err != nil {
		t.Fatal(err)
	}
	writeBatchFile(t, f.tasks, list)
	return f
}

func writeBatchFile(t testing.TB, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f refundBatchFiles) read(t testing.TB, args ...string) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := runRisk(append(f.common(), args...), &out, io.Discard); err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return out.Bytes()
}

func (f refundBatchFiles) common() []string {
	return []string{"stream", "--policy", f.policy, "--db", f.db, "--region", "eu-demo",
		"--environment", refundScope.Environment, "--connector", refundScope.Connector, "--at", refundBatchCutoff}
}

func (f refundBatchFiles) reject(t testing.TB, args ...string) error {
	t.Helper()
	var out bytes.Buffer
	err := runRisk(append(f.common(), args...), &out, io.Discard)
	if err == nil || out.Len() != 0 {
		t.Fatalf("wanted rejection and no pages for %v: %v, %d bytes", args, err, out.Len())
	}
	return err
}

// Use the existing one-task command as the independent oracle, including its
// JSON field order, exact digest, coverage, evidence order and replay marker.
func (f refundBatchFiles) reference(t testing.TB, ids []string, args ...string) []byte {
	t.Helper()
	var pages [][]byte
	for _, id := range ids {
		pages = append(pages, bytes.TrimSuffix(f.read(t, append([]string{"--task", id}, args...)...), []byte("\n")))
	}
	return append(append([]byte{'['}, bytes.Join(pages, []byte{','})...), ']', '\n')
}

func (f refundBatchFiles) check(t testing.TB, want []byte, args ...string) []stream.Page {
	t.Helper()
	raw := f.read(t, append([]string{"--tasks", f.tasks}, args...)...)
	if !bytes.Equal(raw, want) {
		t.Fatalf("batch differs from individual CLI pages with %v (%d bytes, want %d)", args, len(raw), len(want))
	}
	var pages []stream.Page
	if err := json.Unmarshal(raw, &pages); err != nil {
		t.Fatal(err)
	}
	return pages
}

func (f refundBatchFiles) plan(t testing.TB, workers int) refundBatchPlan {
	t.Helper()
	p := refundBatchPlan{path: f.db, policyPath: f.policy, scope: refundScope, region: "eu-demo", workers: workers}
	if err := p.bind(f.tasks, refundBatchCutoff, ""); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRefundBatchCLIReplayRestartAndRollback(t *testing.T) {
	ids := []string{scaleTask(1), "T-17", scaleTask(0), scaleTask(1)}
	f := newRefundBatchFiles(t, ids)
	store := seedRefundDelta(t, f.db)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	before := f.reference(t, ids)
	baseline := f.check(t, before)
	if len(baseline) != len(ids) || slices.Contains(baseline[2].ReasonCodes, "authorization_revoked_at_attempt") {
		t.Fatal("unexpected baseline")
	}
	_, policy := readRefundPolicy(t)
	root := scaleTask(0)
	revoke := refundExport(t, policy, "business-approvals", "batch-late-revoke", historyTime("10:11:00"), []any{
		map[string]any{"event_id": root + "/revoked", "task_id": root, "authorization_id": root + "/approval",
			"decision": "revoked", "fields": nil, "observed_at": historyTime("10:00:30")},
	})
	later := []string{"--known-at", "2026-12-20T10:11:00Z"}
	for delivery := range 2 {
		writer, err := stream.Open(f.db, policy, refundScope, false)
		if err != nil {
			t.Fatal(err)
		}
		commit := appendRefund(t, writer, "business-approvals", revoke)
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if commit.Replayed != (delivery == 1) || commit.Generation != baseline[0].Generation+1 {
			t.Fatalf("redelivery changed the committed generation: %+v", commit)
		}
		want := f.reference(t, ids, later...)
		for _, args := range [][]string{
			nil, {"--workers", "20"}, {"--checked-digest", "--workers", "2"},
			{"--reuse-tail"}, {"--reuse-tail", "--prepare-dynamic", "--preload-task-index-mib", "1", "--workers", "20"},
			{"--read-segments"}, {"--event-index"},
		} {
			pages := f.check(t, want, slices.Concat(later, args)...)
			for i, page := range pages {
				if page.Generation != commit.Generation || page.RootTaskID != ids[i] ||
					slices.Contains(page.ReasonCodes, "authorization_revoked_at_attempt") != (i == 2) {
					t.Fatalf("late revocation at wrong position on delivery %d: %+v", delivery, i)
				}
			}
		}
		full := f.reference(t, ids, append(later, "--compare-full", "--event-index")...)
		pages := f.check(t, full, append(later, "--compare-full", "--reuse-tail", "--prepare-dynamic")...)
		for i, page := range pages {
			if !page.ComparedFullReplay {
				t.Fatalf("missing full comparison at %d", i)
			}
		}
		earlier := f.reference(t, ids)
		old := f.check(t, earlier, "--workers", "3", "--checked-digest")
		if !old[0].KnownAt.Equal(historyTime("10:10:00")) || !old[0].At.Equal(historyTime("10:10:00")) ||
			old[2].FullReportDigest != baseline[2].FullReportDigest ||
			slices.Contains(old[2].ReasonCodes, "authorization_revoked_at_attempt") {
			t.Fatal("business or knowledge time escaped the batch")
		}
		if !bytes.Equal(want, f.reference(t, ids, later...)) {
			t.Fatal("old CLI result changed after switching readers")
		}
	}
}

func TestRefundBatchFlagsAndWholeFileBeforeOpen(t *testing.T) {
	f := newRefundBatchFiles(t, []string{"T-17"})
	preflight := func(args ...string) {
		t.Helper()
		err := f.reject(t, args...)
		if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), f.db) {
			t.Fatalf("database accessed before validation of %v: %v", args, err)
		}
	}
	for _, invalid := range [][]string{
		{"--workers", "0"}, {"--workers", "-1"}, {"--workers", "21"}, {"--workers", "NaN"},
		{"--task", "T-17"}, {"--task="}, {"--input", "-"}, {"--input="}, {"--follow"},
		{"--build-task-index"}, {"--checkpoint"}, {"--build-checkpoint"}, {"--repack-checkpoint"},
		{"--full-report"}, {"--full-report=false"}, {"--prepare-dynamic"}, {"--compare-full", "--workers", "2"},
		{"--event-index", "--reuse-tail"}, {"--checked-digest", "--reuse-tail"},
		{"--preload-task-index-mib", "0"}, {"--preload-task-index-mib", "-1"}, {"--preload-task-index-mib", "129"},
		{"--event-index", "--preload-task-index-mib", "1"}, {"--read-segments", "--preload-task-index-mib", "1"},
		{"--read-segments", "--event-index"}, {"--at", ""}, {"--at", "invalid"}, {"--known-at", "0001-01-01T00:00:00Z"},
		{"--region", "other"}, {"--connector", "other"}, {"--environment", "other"}, {"unexpected"},
	} {
		preflight(append([]string{"--tasks", f.tasks}, invalid...)...)
	}
	preflight("--task", "T-17", "--workers", "1")
	preflight("--task", "T-17", "--prepare-dynamic=false")
	preflight("--tasks", "-")
	preflight("--tasks=")
	preflight("--tasks", "//example.invalid/tasks.json")
	preflight("--tasks", f.tasks, "--db", "file://invalid/refund.db")
	preflight("--tasks", f.tasks, "--known-at", "2026-12-20T10:09:59Z")
	for _, bad := range []string{
		"", "null", "[]", "[null]", `["T-17",""]`, `["T-17",2]`, `["T-17",{"task":"T-18","region":"other"}]`,
		`["T-17"] []`, `["T-17","../other"]`, `["file:foo"]`, `["a\\b"]`, `["C:foo"]`, `["--input"]`,
		`["` + strings.Repeat("x", 129) + `"]`, "[" + strings.Repeat(`"a",`, 500) + `"b"]`,
		strings.Repeat(" ", maxRefundTaskFile) + `["T-17"]`,
	} {
		writeBatchFile(t, f.tasks, []byte(bad))
		preflight("--tasks", f.tasks)
	}
	writeBatchFile(t, f.tasks, []byte(`["a","b","c","d","e"]`))
	preflight("--tasks", f.tasks, "--compare-full")
	writeBatchFile(t, f.tasks, []byte("["+strings.Repeat(`"a",`, 499)+`"b"]`))
	if ids, err := readRefundTaskIDs(f.tasks); err != nil || len(ids) != 500 {
		t.Fatalf("valid upper boundary rejected: %v", err)
	}
	if _, err := os.Stat(f.db); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("validation created a database")
	}
}

func TestRefundBatchRequiresRequestedPreparation(t *testing.T) {
	ids := []string{"T-17"}
	f := newRefundBatchFiles(t, ids)
	if err := seedRefundIndex(t, f.db).Close(); err != nil {
		t.Fatal(err)
	}
	before := f.reference(t, ids)
	for _, args := range [][]string{{"--reuse-tail", "--prepare-dynamic"}, {"--preload-task-index-mib", "1"}} {
		if err := f.reject(t, append([]string{"--tasks", f.tasks}, args...)...); !strings.Contains(err.Error(), "prepar") && !strings.Contains(err.Error(), "preload") {
			t.Fatal(err)
		}
	}
	f.check(t, before, "--reuse-tail")
	f.check(t, before)
}

func TestRefundBatchPreparedGapsRemainUnknown(t *testing.T) {
	ids := []string{"T-17", "T-17"}
	f := newRefundBatchFiles(t, ids)
	_, policy := readRefundPolicy(t)
	store, err := stream.Open(f.db, policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, source := range []string{"directory", "effective-permissions", "approved-tasks", "task-instances", "tool-runtime", "business-ledger", "business-approvals"} {
		raw := refundFixture(t, source)
		if source == "business-approvals" {
			raw = bytes.Replace(raw, []byte("10000"), []byte("20000"), 1)
		}
		appendRefund(t, store, source, raw)
	}
	if _, err := store.BuildTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, signal := range []stream.SourceSignal{
		{SourceID: "business-ledger", State: "gap", At: historyTime("10:08:00"), KnownAt: historyTime("10:11:00"), EvidenceRef: "synthetic-gap"},
		{SourceID: "business-ledger", State: "reconciled", At: historyTime("10:09:00"), KnownAt: historyTime("10:12:00"), EvidenceRef: "synthetic-recovery"},
		{SourceID: "business-ledger", State: "gap", At: historyTime("10:09:30"), KnownAt: historyTime("10:13:00"), EvidenceRef: strings.Repeat("x", maxRefundBatchPage)},
	} {
		if _, err := store.Mark(signal); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for i, decision := range []string{"satisfied", "unknown", "satisfied"} {
		known := historyTime(fmt.Sprintf("10:%02d:00", 10+i)).Format(time.RFC3339)
		want := f.reference(t, ids, "--known-at", known)
		pages := f.check(t, want, "--known-at", known, "--reuse-tail", "--prepare-dynamic", "--workers", "2")
		if pages[0].Decision != decision || (len(pages[0].CoverageGaps) == 1) != (i == 1) {
			t.Fatalf("misleading coverage at %s: %s", known, pages[0].Decision)
		}
	}
	if err := f.reject(t, "--tasks", f.tasks, "--known-at", "2026-12-20T10:13:00Z"); !strings.Contains(err.Error(), "256 KiB") {
		t.Fatalf("oversized coverage did not reject the entire result: %v", err)
	}
}

func TestRefundBatchRecheckAuthorityAndCancel(t *testing.T) {
	f := newRefundBatchFiles(t, []string{"T-17", "T-17"})
	if err := seedRefundIndex(t, f.db).Close(); err != nil {
		t.Fatal(err)
	}
	p := f.plan(t, 2)
	data, err := p.collect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	raw, policy := readRefundPolicy(t)
	writeBatchFile(t, f.policy, append(slices.Clone(raw), ' '))
	if err := p.publish(t.Context(), &out, data); err == nil || out.Len() != 0 {
		t.Fatal("policy replacement published pages")
	}
	policy.TenantID = "other-enterprise"
	changed, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	writeBatchFile(t, f.policy, changed)
	f.reject(t, "--tasks", f.tasks)
	if err := p.publish(t.Context(), &out, data); err == nil || out.Len() != 0 {
		t.Fatal("tenant switch published pages")
	}
	if err := os.Remove(f.policy); err != nil {
		t.Fatal(err)
	}
	if err := p.publish(t.Context(), &out, data); err == nil || out.Len() != 0 {
		t.Fatal("missing policy published pages")
	}
	writeBatchFile(t, f.policy, raw)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, err := range []error{p.run(ctx, &out), p.publish(ctx, &out, data)} {
		if !errors.Is(err, context.Canceled) || out.Len() != 0 {
			t.Fatalf("canceled work published pages: %v", err)
		}
	}
	if err := p.run(t.Context(), &out); err != nil || !bytes.Equal(data, out.Bytes()) {
		t.Fatalf("restart after cancellation failed: %v", err)
	}
}

func TestRefundBatchDiscardPartialResults(t *testing.T) {
	ids := []string{"first", "second", "third"}
	failed := errors.New("read failed")
	data, err := orderedRefundPages(t.Context(), ids, 1, func(_ context.Context, id string) (stream.Page, error) {
		if id == "second" {
			return stream.Page{}, failed
		}
		return stream.Page{RootTaskID: id}, nil
	})
	if !errors.Is(err, failed) || data != nil {
		t.Fatal("read error returned partial pages")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	data, err = orderedRefundPages(ctx, ids, 1, func(_ context.Context, id string) (stream.Page, error) {
		if id == "second" {
			cancel()
		}
		return stream.Page{RootTaskID: id}, nil
	})
	if !errors.Is(err, context.Canceled) || data != nil {
		t.Fatal("interruption returned partial pages")
	}
	for _, n := range []int{maxRefundBatchPage + 1, maxRefundBatchPage, maxRefundBatchPage / 2} {
		payload := strings.Repeat("x", n)
		data, err = orderedRefundPages(t.Context(), make([]string, 132), 2, func(context.Context, string) (stream.Page, error) {
			return stream.Page{Decision: payload}, nil
		})
		if err == nil || data != nil {
			t.Fatal("oversized page or batch was published")
		}
	}
}

func TestRefundBatchWorkersAndOrder(t *testing.T) {
	const workers = 20
	ids := make([]string, maxRefundBatchTasks)
	for i := range ids {
		ids[i] = strconv.Itoa(i)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var entered, active atomic.Int64
	ready := make(chan struct{})
	raw, err := orderedRefundPages(ctx, ids, workers, func(ctx context.Context, id string) (stream.Page, error) {
		if active.Add(1) > workers {
			return stream.Page{}, errors.New("worker budget exceeded")
		}
		defer active.Add(-1)
		if entered.Add(1) == workers {
			close(ready)
		}
		select {
		case <-ready:
			return stream.Page{RootTaskID: id}, nil
		case <-ctx.Done():
			return stream.Page{}, ctx.Err()
		}
	})
	var pages []stream.Page
	if err != nil || json.Unmarshal(raw, &pages) != nil || len(pages) != len(ids) || active.Load() != 0 || entered.Load() != int64(len(ids)) {
		t.Fatalf("worker pool failed: %v (%d pages, %d reads)", err, len(pages), entered.Load())
	}
	for i, page := range pages {
		if page.RootTaskID != ids[i] {
			t.Fatalf("out-of-order page %d", i)
		}
	}
}

type refundBatchWriter func([]byte) (int, error)

func (w refundBatchWriter) Write(data []byte) (int, error) { return w(data) }

func TestRefundBatchReleasesLockBeforeOutput(t *testing.T) {
	f := newRefundBatchFiles(t, []string{"T-17"})
	if err := seedRefundIndex(t, f.db).Close(); err != nil {
		t.Fatal(err)
	}
	p := f.plan(t, 1)
	err := p.run(t.Context(), refundBatchWriter(func(data []byte) (int, error) {
		writer, err := stream.Open(f.db, p.policy, p.scope, false)
		if err != nil {
			return 0, err
		}
		return len(data) - 1, writer.Close()
	}))
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("lock retained or short write not reported: %v", err)
	}
}

// Start this local test executable in a new process with the real Run entry.
// Restrict the helper to the read-only command assembled by the parent.
func TestRefundBatchCLIChild(t *testing.T) {
	args := flag.Args()
	if len(args) < 3 || !slices.Equal(args[:3], []string{"risk", "stream", "--tasks"}) {
		return
	}
	os.Args = append([]string{os.Args[0]}, args...)
	Run()
	os.Exit(0)
}

func (f refundBatchFiles) child(t *testing.T, workers string, want []byte) time.Duration {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-test.run=^TestRefundBatchCLIChild$", "--", "risk", "stream", "--tasks", f.tasks, "--workers", workers}
	cmd := exec.CommandContext(t.Context(), executable, append(args, f.common()[1:]...)...)
	start := time.Now()
	got, err := cmd.Output()
	elapsed := time.Since(start)
	if want == nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(got) != 0 || !bytes.Contains(exit.Stderr, []byte("--workers")) {
			t.Fatalf("invalid worker count did not fail closed: %v (%d bytes)", err, len(got))
		}
		return elapsed
	}
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("new command process: %v got %d bytes, expected %d", err, len(got), len(want))
	}
	return elapsed
}

func refundBatchWindow(t testing.TB, runs int) (refundBatchFiles, []byte) {
	t.Helper()
	start := time.Now()
	var ids []string
	for i := range tailReaders {
		ids = append(ids, scaleTask(tailReaders-1-i))
	}
	f := newRefundBatchFiles(t, ids)
	if err := refundPhaseFixture(t, f.db, runs).Close(); err != nil {
		t.Fatal(err)
	}
	setup := time.Since(start)
	start = time.Now()
	want := f.reference(t, ids)
	t.Logf("runs=%d setup=%s individual_cli_calls=%d individual_elapsed=%s output_bytes=%d", runs, setup, len(ids), time.Since(start), len(want))
	return f, want
}

func TestRefundBatchHighPacketCLI(t *testing.T) {
	for _, runs := range []int{428, 3007} {
		t.Run(strconv.Itoa(runs), func(t *testing.T) {
			f, want := refundBatchWindow(t, runs)
			f.child(t, "21", nil)
			for _, workers := range []string{"1", "20"} {
				t.Logf("runs=%d workers=%s fresh_test_process_cli=%s", runs, workers, f.child(t, workers, want))
				for _, mode := range [][]string{nil, {"--checked-digest"}, {"--reuse-tail", "--preload-task-index-mib", "8", "--prepare-dynamic"}} {
					start := time.Now()
					pages := f.check(t, want, append([]string{"--workers", workers}, mode...)...)
					t.Logf("runs=%d workers=%s flags=%v cli_with_check=%s", runs, workers, mode, time.Since(start))
					if len(pages) != tailReaders {
						t.Fatal("incorrect batch size")
					}
					for i, page := range pages {
						if page.Generation != uint64(runs) || page.RootTaskID != scaleTask(tailReaders-1-i) ||
							page.TransactionCount != 32 || !page.MoreEvidence || page.ComparedFullReplay {
							t.Fatalf("incorrect result at %d", i)
						}
					}
				}
			}
		})
	}
}

// Parsed and already open. B.Loop excludes fixture, individual CLI reference,
// flag parsing and open. A whole iteration includes the byte equality check.
func BenchmarkRefundBatchOpenReader(b *testing.B) {
	for _, runs := range []int{428, 3007} {
		b.Run(strconv.Itoa(runs), func(b *testing.B) {
			f, want := refundBatchWindow(b, runs)
			for _, workers := range []int{1, 20} {
				b.Run(fmt.Sprintf("workers-%d", workers), func(b *testing.B) {
					p := f.plan(b, workers)
					store, err := stream.Open(p.path, p.policy, p.scope, true)
					if err != nil {
						b.Fatal(err)
					}
					defer store.Close()
					b.ReportAllocs()
					for b.Loop() {
						got, err := p.execute(b.Context(), store)
						if err != nil || !bytes.Equal(got, want) {
							b.Fatalf("open reader disagrees with individual CLI: %v", err)
						}
					}
				})
			}
		})
	}
}
