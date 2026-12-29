package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	bolt "go.etcd.io/bbolt"
)

// Only use an explicitly selected, closed copy of the synthetic scale fixture.
func TestBuildRefundCheckpoint(t *testing.T) {
	measureCheckpointBuild(t, "CATCHCLAW_REFUND_CHECKPOINT_BUILD_COPY", false)
}

// No stats walk, previous lookup or sample sequence before the timed call.
func TestRepackRefundCheckpoint(t *testing.T) {
	measureCheckpointBuild(t, "CATCHCLAW_REFUND_CHECKPOINT_REPACK_COPY", true)
}

// A separate preparation step on a dedicated synthetic copy. The fixed
// reference and timed new files must never be supplied to this maintenance.
func TestRepackRefundCompactDirectory(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_COMPACT_COPY")
	if path == "" {
		t.Skip("select a dedicated compact-reference-428.db copy")
	}
	if filepath.Base(path) != "compact-reference-428.db" {
		t.Fatal("repacking requires the separate compact-reference-428.db copy")
	}
	policyPath := filepath.Join("..", "..", "..", "examples", "enterprise", "behavior", "demo", "import-policy.json")
	args := []string{"stream", "--policy", policyPath, "--db", path, "--region", "eu-demo",
		"--environment", "prod-sim", "--connector", "refund-shared", "--repack-task-directory"}
	var output bytes.Buffer
	start := time.Now()
	if err := runRisk(args, &output, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report stream.TaskDirectoryReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || report.Generation != mixedBase+mixedWrites || report.Base != mixedBase || report.Tasks != 20_000 || report.Bytes <= 0 {
		t.Fatalf("unexpected compact directory: %s %v", output.String(), err)
	}
	t.Logf("maintenance_ms=%.3f report=%s", ms(time.Since(start)), output.String())
}

func measureCheckpointBuild(t *testing.T, variable string, repack bool) {
	t.Helper()
	path := os.Getenv(variable)
	if path == "" {
		t.Skipf("set %s to a dedicated copy", variable)
	}
	_, policy := readRefundPolicy(t)
	start := time.Now()
	store, err := stream.OpenForTaskIndex(path, policy, refundScope)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	open := time.Since(start)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start = time.Now()
	at := historyTime("10:10:00")
	action := store.BuildCheckpoint
	if repack {
		action = store.RepackCheckpoint
	}
	report, err := action(t.Context(), at, at)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("repack=%t open_ms=%.3f build_ms=%.3f total_alloc_bytes=%d checkpoint %+v", repack, ms(open), ms(elapsed), after.TotalAlloc-before.TotalAlloc, report)
	if report.Tasks != 20000 || report.Segments < 1 {
		t.Fatal("incomplete scale checkpoint")
	}
}

type checkpointSamples struct {
	Mode           string                     `json:"mode"`
	Visibility     string                     `json:"visibility,omitempty"`
	DigestMode     string                     `json:"digest_mode,omitempty"`
	DenseSources   bool                       `json:"dense_sources,omitempty"`
	Seed           uint64                     `json:"seed"`
	Workers        int                        `json:"workers"`
	Go             string                     `json:"go"`
	Procs          int                        `json:"gomaxprocs"`
	Size           int64                      `json:"database_bytes"`
	Open           time.Duration              `json:"open_ns"`
	Ready          time.Duration              `json:"ready_ns,omitempty"`
	Preloaded      int64                      `json:"preloaded_bytes,omitempty"`
	PrepareDynamic time.Duration              `json:"prepare_dynamic_ns,omitempty"`
	Preparation    *stream.DynamicPreparation `json:"dynamic_preparation,omitempty"`
	Wall           time.Duration              `json:"wall_ns"`
	BytesPerQuery  uint64                     `json:"mean_alloc_bytes"`
	ResponseDigest string                     `json:"pages_sha256"`
	Tasks          []int                      `json:"task_numbers"`
	Total          []time.Duration            `json:"total_ns"`
	Proof          []time.Duration            `json:"proof_ns"`
	Lookup         []time.Duration            `json:"lookup_ns"`
	Encoding       []time.Duration            `json:"encode_ns"`
	Remaining      []time.Duration            `json:"remaining_ns"`
	Path           []string                   `json:"paths,omitempty"`
	Directory      []time.Duration            `json:"segment_directory_ns,omitempty"`
	Payload        []time.Duration            `json:"segment_payload_ns,omitempty"`
	Evaluation     []time.Duration            `json:"evaluation_ns,omitempty"`
	Details        []stream.QueryTiming       `json:"query_details,omitempty"`
}

// Generate the request order only in a reader process after the checkpoint
// has been committed. All 500 observations, including the first 20, are timed.
func TestMeasureRefundCheckpoint(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_CHECKPOINT_DB")
	if path == "" {
		t.Skip("select an independently copied synthetic database")
	}
	mode := os.Getenv("CATCHCLAW_REFUND_CHECKPOINT_MODE")
	digest := os.Getenv("CATCHCLAW_REFUND_DIGEST")
	visibility := os.Getenv("CATCHCLAW_REFUND_VISIBILITY")
	reuse := os.Getenv("CATCHCLAW_REFUND_REUSE_TAIL") == "1"
	prepare := os.Getenv("CATCHCLAW_REFUND_PREPARE_DYNAMIC") == "1"
	denseSources := os.Getenv("CATCHCLAW_REFUND_DENSE_SOURCES")
	if err := refundPhaseSettings(mode, digest, visibility, reuse, prepare); err != nil {
		t.Fatal(err)
	}
	if denseSources != "" && (denseSources != "1" || mode != "block-reference" || visibility != "fixed" || digest != "checked" || reuse || prepare) {
		t.Fatal("dense source comparison requires CATCHCLAW_REFUND_DENSE_SOURCES=1 with fixed ordinary checked queries")
	}
	_, policy := readRefundPolicy(t)
	if mode == "phase-replay" {
		seed, err := strconv.ParseUint(os.Getenv("CATCHCLAW_REFUND_CHECKPOINT_SEED"), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		store, err := stream.Open(path, policy, refundScope, true)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		id := refundPhaseTasks(seed)[0]
		t.Logf("mode=phase-replay seed=%d slot=0 task=%s", seed, scaleTask(id))
		checkRefundPhaseReplay(t, store, id, mixedBase+mixedWrites, 1_000_109)
		return
	}
	if mode == "verify" {
		checkEveryRefundPage(t, path)
		checkCheckpointSize(t, path)
		return
	}
	if mode == "replay" {
		checkCheckpointReplay(t, path)
		return
	}
	samplePath := os.Getenv("CATCHCLAW_REFUND_CHECKPOINT_SAMPLES")
	if _, err := os.Lstat(samplePath); samplePath == "" || !os.IsNotExist(err) {
		t.Fatal("provide an unused sample path")
	}
	seed, err := strconv.ParseUint(os.Getenv("CATCHCLAW_REFUND_CHECKPOINT_SEED"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	count, workers := 500, 20
	switch mode {
	case "first", "ready-first":
		count, workers = 1, 1
	case "burst", "ready-burst", "repeat", "reference", "block-reference", "loaded-reference":
	default:
		t.Fatal("choose first, ready-first, burst, ready-burst, repeat, reference, block-reference, loaded-reference, verify or replay")
	}
	ids := refundPhaseTasks(seed)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data := checkpointSamples{Mode: mode, Seed: seed, Workers: workers, Go: runtime.Version(), Procs: runtime.GOMAXPROCS(0),
		Size: info.Size(), Tasks: ids[:count], Total: make([]time.Duration, count), Proof: make([]time.Duration, count),
		Lookup: make([]time.Duration, count), Encoding: make([]time.Duration, count), Remaining: make([]time.Duration, count)}
	start := time.Now()
	store, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	data.Open = time.Since(start)
	at := historyTime("10:10:00")
	ctx := t.Context()
	dynamic := mode == "reference" || mode == "block-reference" || mode == "loaded-reference"
	data.Visibility, data.DigestMode = visibility, digest
	data.DenseSources = denseSources == "1"
	if data.Visibility != "" && (mode != "block-reference" || reuse ||
		(data.Visibility != "fixed" && data.Visibility != "moving")) {
		t.Fatal("visibility requires fixed or moving cutoffs on the ordinary block reader")
	}
	if dynamic {
		data.Path = make([]string, count)
		data.Evaluation = make([]time.Duration, count)
		if reuse || data.Visibility != "" {
			data.Details = make([]stream.QueryTiming, count)
		}
	}
	if mode == "reference" {
		data.Directory = make([]time.Duration, count)
		data.Payload = make([]time.Duration, count)
	}
	if mode == "loaded-reference" {
		start := time.Now()
		data.Preloaded, err = store.PreloadTaskIndex(ctx, 80<<20)
		data.Ready = time.Since(start)
		if err != nil || data.Preloaded == 0 {
			t.Fatalf("task preload failed (%d bytes): %v", data.Preloaded, err)
		}
	}
	if mode == "ready-first" || mode == "ready-burst" {
		start := time.Now()
		ready, err := store.PrepareCheckpoint(ctx, at, at)
		data.Ready = time.Since(start)
		if err != nil || !ready {
			t.Fatalf("source preparation failed (ready=%v): %v", ready, err)
		}
	}
	if prepare {
		if !dynamic || !reuse {
			t.Fatal("dynamic preparation requires an explicit dynamic reuse benchmark")
		}
		start := time.Now()
		prep, err := store.PrepareDynamic(ctx, at, at)
		data.PrepareDynamic = time.Since(start)
		if err != nil || !prep.Ready || prep.Generation != mixedBase+mixedWrites || prep.TailState != "load" || prep.ActiveGaps != 0 || prep.TailRows != 100 {
			t.Fatalf("dynamic preparation failed: %+v %v", prep, err)
		}
		data.Preparation = &prep
		t.Logf("dynamic_prepare_ns=%d directory_ns=%d coverage_ns=%d configuration_ns=%d tail_ns=%d runs=%d globals=%d tail_rows=%d", data.PrepareDynamic, prep.Directory, prep.Coverage, prep.Configuration, prep.Tail, prep.Runs, prep.ConfigurationFacts, prep.TailRows)
	}
	hashes := make([][sha256.Size]byte, count)
	read := func(slot int) error {
		id := ids[slot]
		task := scaleTask(id)
		knownAt := at
		if data.Visibility == "moving" {
			// All 64 cutoffs are beyond the last observation in the scale fixture.
			// Use the request slot, never a wall clock or the scheduling order.
			knownAt = at.Add(time.Duration(slot%64) * time.Millisecond)
		}
		var timing stream.QueryTiming
		begin := time.Now()
		var page stream.Page
		if dynamic {
			var err error
			options := stream.QueryOptions{Timing: &timing, ReadSegments: mode == "reference", PreferDenseSourceReads: data.DenseSources}
			if reuse {
				page, err = store.PageWithReuse(ctx, task, at, at, options)
			} else {
				var snap stream.Snapshot
				snap, err = store.QueryWithOptions(ctx, task, at, knownAt, options)
				if err == nil && digest != "" {
					page, err = snap.FirstPageWithTiming(&timing, digest == "checked")
				} else if err == nil {
					page, err = snap.FirstPage()
				}
			}
			if err != nil {
				return err
			}
			want := "segment"
			switch mode {
			case "loaded-reference":
				want = "preloaded"
			case "block-reference":
				want = "block"
			}
			if id%mixedStride == 0 {
				want = "tail"
			}
			if timing.Path != want {
				return fmt.Errorf("expected %s for %s, got %s", want, task, timing.Path)
			}
			if data.Preparation != nil && (timing.SourceRead != 0 || timing.TailRead != 0 || want == "tail" && timing.TailState != "reuse") {
				return fmt.Errorf("prepared inputs reloaded at slot %d", slot)
			}
		} else {
			p, err := store.CheckpointPage(ctx, task, at, at, stream.QueryOptions{Timing: &timing})
			if err != nil {
				return err
			}
			if timing.Path != "checkpoint" {
				return fmt.Errorf("unexpected fallback for %s via %s", task, timing.Path)
			}
			page = p
		}
		encode := time.Now()
		raw, err := json.Marshal(page)
		end := time.Now()
		if err != nil {
			return err
		}
		if !page.At.Equal(at) || !page.KnownAt.Equal(knownAt) ||
			page.Generation != mixedBase+mixedWrites || page.Decision != "violated" || page.RootTaskID != task ||
			page.TransactionCount != 32 || page.GrossMinor == nil || *page.GrossMinor != 3200 || len(page.Evidence) != 50 || !page.MoreEvidence ||
			slices.Contains(page.ReasonCodes, "authorization_revoked_at_attempt") != (id%mixedStride == 0) {
			return fmt.Errorf("unexpected checkpoint page for %s", task)
		}
		data.Total[slot] = end.Sub(begin)
		data.Proof[slot] = timing.Sources
		data.Lookup[slot] = timing.Relationships
		data.Encoding[slot] = end.Sub(encode)
		if digest != "" {
			timing.JSON = data.Encoding[slot]
			if !validRefundPhases(timing, data.Total[slot], digest) {
				return fmt.Errorf("unexpected query phases at slot %d: %+v", slot, timing)
			}
		}
		data.Remaining[slot] = data.Total[slot] - data.Proof[slot] - data.Lookup[slot] - data.Encoding[slot]
		if dynamic {
			data.Path[slot] = timing.Path
			data.Evaluation[slot] = timing.Evaluation
			if data.Details != nil {
				data.Details[slot] = timing
			}
		}
		if mode == "reference" {
			data.Directory[slot] = timing.SegmentDirectory
			data.Payload[slot] = timing.SegmentPayload
		}
		hashes[slot] = sha256.Sum256(raw)
		return nil
	}
	var ready, done sync.WaitGroup
	gate := make(chan struct{})
	errs := make([]error, workers)
	ready.Add(workers)
	for worker := range workers {
		done.Go(func() {
			ready.Done()
			<-gate
			for slot := worker; slot < count; slot += workers {
				if err := read(slot); err != nil {
					errs[worker] = err
					return
				}
			}
		})
	}
	ready.Wait()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start = time.Now()
	close(gate)
	done.Wait()
	data.Wall = time.Since(start)
	runtime.ReadMemStats(&after)
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	data.BytesPerQuery = (after.TotalAlloc - before.TotalAlloc) / uint64(count)
	h := sha256.New()
	for _, hash := range hashes {
		_, _ = h.Write(hash[:])
	}
	data.ResponseDigest = fmt.Sprintf("%x", h.Sum(nil))
	out, err := os.OpenFile(samplePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(out).Encode(data); err != nil {
		_ = out.Close()
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	first := data.Total[0]
	slices.Sort(data.Total)
	t.Logf("mode=%s seed=%d open_ms=%.3f ready_ms=%.3f preloaded_bytes=%d slot0_ms=%.3f p95_ms=%.3f max_ms=%.3f wall_ms=%.3f pages_sha256=%s",
		mode, seed, ms(data.Open), ms(data.Ready), data.Preloaded, ms(first), ms(data.Total[(95*count+99)/100-1]), ms(data.Total[count-1]), ms(data.Wall), data.ResponseDigest)
}

func refundPhaseTasks(seed uint64) []int {
	ids := make([]int, 10000)
	for i := range ids {
		ids[i] = i
	}
	// The PRNG only reproduces the existing synthetic workload.
	random := rand.New(rand.NewPCG(seed, 28))
	random.Shuffle(len(ids), func(i, j int) { ids[i], ids[j] = ids[j], ids[i] })
	return ids
}

// The forced event traversal also evaluates all visible observations and
// verifies the complete behavior report before producing its first page.
func checkCheckpointReplay(t *testing.T, path string) {
	t.Helper()
	_, policy := readRefundPolicy(t)
	store, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := historyTime("10:10:00")
	task := scaleTask(0)
	var timing stream.QueryTiming
	fromCheckpoint, err := store.CheckpointPage(t.Context(), task, at, at, stream.QueryOptions{Timing: &timing})
	if err != nil || timing.Path != "checkpoint" || fromCheckpoint.ComparedFullReplay || fromCheckpoint.Generation != mixedBase+mixedWrites {
		t.Fatalf("checkpoint unavailable: %s %v", timing.Path, err)
	}
	start := time.Now()
	full, err := store.CheckpointPage(t.Context(), task, at, at, stream.QueryOptions{EventOnly: true, CompareFull: true, Timing: &timing})
	elapsed := time.Since(start)
	if err != nil || timing.Path != "event" || !full.ComparedFullReplay {
		t.Fatalf("forced event replay failed via %s: %v", timing.Path, err)
	}
	witness, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	full.ComparedFullReplay = false
	a, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(fromCheckpoint)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("checkpoint differs from replay: %v", err)
	}
	t.Logf("task=%s generation=%d event_and_full_replay_ms=%.3f witness_sha256=%x checkpoint_sha256=%x report_digest=%s", task, full.Generation, ms(elapsed), sha256.Sum256(witness), sha256.Sum256(b), full.FullReportDigest)
}

func checkCheckpointSize(t *testing.T, path string) {
	t.Helper()
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("refund-first-pages/v1"))
		if b == nil || b.Sequence() != mixedBase+mixedWrites {
			return fmt.Errorf("missing checkpoint at generation %d", mixedBase+mixedWrites)
		}
		stats := b.Stats()
		t.Logf("checkpoint_page_bytes=%d checkpoint_used_bytes=%d", stats.BranchAlloc+stats.LeafAlloc, stats.BranchInuse+stats.LeafInuse)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func checkEveryRefundPage(t *testing.T, path string) {
	t.Helper()
	_, policy := readRefundPolicy(t)
	store, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := historyTime("10:10:00")
	reuse := os.Getenv("CATCHCLAW_REFUND_REUSE_TAIL") == "1"
	type pair struct{ key, digest [sha256.Size]byte }
	rows := make([]pair, 20000)
	start := time.Now()
	const workers = 6
	var done sync.WaitGroup
	errs := make([]error, workers)
	ctx := t.Context()
	for worker := range workers {
		done.Go(func() {
			for i := worker; i < len(rows); i += workers {
				task := scaleTask(i / 2)
				if i%2 != 0 {
					task += "/child"
				}
				var full stream.Page
				var err error
				options := stream.QueryOptions{ReadSegments: true}
				if reuse {
					full, err = store.PageWithReuse(ctx, task, at, at, options)
				} else {
					var reference stream.Snapshot
					reference, err = store.QueryWithOptions(ctx, task, at, at, options)
					if err == nil {
						full, err = reference.FirstPage()
					}
				}
				if err != nil {
					errs[worker] = err
					return
				}
				var timing stream.QueryTiming
				page, err := store.CheckpointPage(ctx, task, at, at, stream.QueryOptions{Timing: &timing})
				if err != nil {
					errs[worker] = err
					return
				}
				a, err := json.Marshal(full)
				if err != nil {
					errs[worker] = err
					return
				}
				b, err := json.Marshal(page)
				if err != nil || timing.Path != "checkpoint" || !bytes.Equal(a, b) {
					errs[worker] = fmt.Errorf("task %s via %s differs from the ordinary page: %v", task, timing.Path, err)
					return
				}
				rows[i] = pair{sha256.Sum256(append([]byte{'t'}, task...)), sha256.Sum256(a)}
			}
		})
	}
	done.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	slices.SortFunc(rows, func(a, b pair) int { return bytes.Compare(a.key[:], b.key[:]) })
	h := sha256.New()
	for _, item := range rows {
		_, _ = h.Write(item.key[:])
		_, _ = h.Write(item.digest[:])
	}
	t.Logf("independent_pages=%d elapsed_ms=%.3f ordered_page_digest=sha256:%x", len(rows), ms(time.Since(start)), h.Sum(nil))
}

// Changes only a disposable synthetic copy, never the checkpoint input.
func TestInvalidateRefundCheckpointCopy(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_CHECKPOINT_INVALIDATE_COPY")
	if path == "" {
		t.Skip("select a disposable synthetic checkpoint copy")
	}
	_, policy := readRefundPolicy(t)
	at := historyTime("10:10:00")
	type reading struct {
		report string
		path   string
		page   [sha256.Size]byte
	}
	inspect := func(store *stream.Store, id int, after bool) reading {
		t.Helper()
		task := scaleTask(id)
		var timing stream.QueryTiming
		start := time.Now()
		page, err := store.CheckpointPage(t.Context(), task, at, at, stream.QueryOptions{Timing: &timing})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		expected := uint64(mixedBase + mixedWrites)
		if after {
			expected++
		}
		if page.Generation != expected || (timing.Path == "checkpoint") == after ||
			slices.Contains(page.ReasonCodes, "authorization_revoked_at_attempt") != (id == 1 && after) {
			t.Fatalf("wrong generation, path or decision for %s at %d via %s", task, page.Generation, timing.Path)
		}
		start = time.Now()
		snapshot, err := store.QueryWithOptions(t.Context(), task, at, at, stream.QueryOptions{EventOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		ordinary, err := snapshot.FirstPage()
		if err != nil {
			t.Fatal(err)
		}
		event := time.Since(start)
		a, err := json.Marshal(ordinary)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(page)
		if err != nil || !bytes.Equal(a, b) {
			t.Fatalf("event path disagrees for %s: %v", task, err)
		}
		result := reading{page.FullReportDigest, timing.Path, sha256.Sum256(b)}
		t.Logf("task=%s generation=%d path=%s read_ms=%.3f event_ms=%.3f page_sha256=%x", task, page.Generation, result.path, ms(elapsed), ms(event), result.page)
		return result
	}
	store, err := stream.OpenForTaskIndex(path, policy, refundScope)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	before := [2]reading{inspect(store, 1, false), inspect(store, 2, false)}
	task := scaleTask(1)
	revoke := refundExport(t, policy, "business-approvals", "checkpoint-late", at, []any{map[string]any{
		"event_id": task + "/revoked", "task_id": task, "authorization_id": task + "/approval",
		"decision": "revoked", "fields": nil, "observed_at": historyTime("10:00:30"),
	}})
	start := time.Now()
	commit, err := store.Append("business-approvals", revoke, historyTime("10:20:00"))
	if err != nil || commit.Replayed || commit.Generation != mixedBase+mixedWrites+1 || commit.Observations != 1 {
		t.Fatalf("late revocation: %+v %v", commit, err)
	}
	t.Logf("generation=%d append_ms=%.3f", commit.Generation, ms(time.Since(start)))
	var after [2]reading
	for i, prior := range before {
		after[i] = inspect(store, i+1, true)
		if after[i].report == prior.report {
			t.Fatal("stale coverage after append")
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	for i, expected := range after {
		if got := inspect(reader, i+1, true); got != expected {
			t.Fatalf("path or response changed after restart for task %d", i+1)
		}
	}
}
