package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

const mixedNextBase = 428

type mixedNextCase struct {
	Task    int       `json:"task"`
	At      time.Time `json:"at"`
	KnownAt time.Time `json:"known_at"`
}

func mixedNextCases() []mixedNextCase {
	at, known := historyTime("10:10:00"), historyTime("10:20:00")
	return []mixedNextCase{
		{1, at, known},                      // affected by the late decision
		{1, at, at},                         // earlier knowledge
		{1, historyTime("10:00:25"), known}, // earlier event time
		{2, at, known},                      // unaffected task
	}
}

func mixedNextExport(t *testing.T, policy ingest.Policy, round int) []byte {
	t.Helper()
	var rows []any
	for _, id := range []int{1, 3, 4, 5} {
		task := scaleTask(id)
		rows = append(rows, map[string]any{
			"event_id": fmt.Sprintf("%s/mixed-next-%03d", task, round),
			"task_id":  task, "authorization_id": task + "/approval",
			"decision": "revoked", "fields": nil, "observed_at": historyTime("10:00:30"),
		})
	}
	return refundExport(t, policy, "business-approvals", fmt.Sprintf("mixed-next-%03d", round),
		historyTime("10:12:00"), rows)
}

type mixedNextWitness struct {
	Generation   uint64 `json:"generation"`
	Selected     int    `json:"selected_observations"`
	Revoked      bool   `json:"revoked"`
	PageSHA256   string `json:"page_sha256"`
	ReportDigest string `json:"full_report_digest"`
}

type mixedNextRead struct {
	mixedNextWitness
	Total  time.Duration      `json:"total_ns"`
	Timing stream.QueryTiming `json:"timing"`
	raw    []byte
}

// Both arms encode the same ordinary first page. Only the reference arm
// additionally compares every visible observation against the event index.
func readMixedNext(ctx context.Context, store *stream.Store, c mixedNextCase, eventOnly, full bool) (mixedNextRead, error) {
	var out mixedNextRead
	begin := time.Now()
	snap, err := store.QueryWithOptions(ctx, scaleTask(c.Task), c.At, c.KnownAt,
		stream.QueryOptions{EventOnly: eventOnly, CompareFull: full, Timing: &out.Timing})
	if err != nil {
		return out, err
	}
	if snap.ComparedFullReplay != full {
		return out, fmt.Errorf("unexpected replay flag")
	}
	page, err := snap.FirstPageWithTiming(&out.Timing, !eventOnly)
	if err != nil {
		return out, err
	}
	// The reference reports that full replay was checked. The measured page
	// retains its normal false flag. All other bytes must agree.
	page.ComparedFullReplay = false
	encode := time.Now()
	out.raw, err = json.Marshal(page)
	out.Timing.JSON = time.Since(encode)
	out.Total = time.Since(begin)
	out.Generation, out.Selected = snap.Generation, snap.SelectedFacts
	out.Revoked = slices.Contains(page.ReasonCodes, "authorization_revoked_at_attempt")
	out.PageSHA256 = fmt.Sprintf("%x", sha256.Sum256(out.raw))
	out.ReportDigest = page.FullReportDigest
	if err != nil || out.ReportDigest == "" || !eventOnly && out.Timing.DigestPath != "checked" {
		return out, fmt.Errorf("invalid checked first page: %v", err)
	}
	return out, nil
}

func mixedNextReference(t *testing.T, store *stream.Store, cases []mixedNextCase, gen uint64, full bool) []mixedNextRead {
	t.Helper()
	out := make([]mixedNextRead, len(cases))
	for i, c := range cases {
		got, err := readMixedNext(t.Context(), store, c, true, full)
		if err != nil || got.Generation != gen || got.Timing.Path != "event" {
			t.Fatalf("reference case %d at generation %d: %+v %v", i, gen, got.Timing, err)
		}
		// Knowledge and event cutoffs exclude the late revocation separately.
		if got.Revoked != (i == 0 && gen > mixedNextBase) {
			t.Fatalf("unexpected revocation for case %d at generation %d", i, gen)
		}
		out[i] = got
	}
	return out
}

func checkMixedNext(t *testing.T, got, want mixedNextRead) {
	t.Helper()
	if err := compareMixedNext(got, want, true); err != nil {
		t.Fatal(err)
	}
}

func compareMixedNext(got, want mixedNextRead, exactBytes bool) error {
	if got.mixedNextWitness != want.mixedNextWitness || exactBytes && !bytes.Equal(got.raw, want.raw) {
		return fmt.Errorf("generation %d: checked page %s (%d facts, %s) differs from reference %s (%d facts)",
			got.Generation, got.PageSHA256, got.Selected, got.Timing.Path, want.PageSHA256, want.Selected)
	}
	return nil
}

type mixedNextWave struct {
	Wall   time.Duration   `json:"wall_ns"`
	Write  time.Duration   `json:"append_ns"`
	Commit stream.Commit   `json:"commit"`
	Reads  []mixedNextRead `json:"reads"`
}

type mixedNextResult struct {
	Mode            string               `json:"mode"`
	OS              string               `json:"os"`
	Arch            string               `json:"arch"`
	Go              string               `json:"go"`
	Procs           int                  `json:"gomaxprocs"`
	Workers         int                  `json:"readers_per_wave"`
	Cases           []mixedNextCase      `json:"cases"`
	BeforeBytes     int64                `json:"database_before_bytes"`
	AfterBytes      int64                `json:"database_after_bytes"`
	Wall            time.Duration        `json:"measured_waves_ns"`
	SeriesWall      time.Duration        `json:"series_ns"`
	Oracle          time.Duration        `json:"oracle_ns"`
	Allocated       uint64               `json:"wave_alloc_bytes"`
	GCs             uint32               `json:"wave_gc_cycles"`
	MaxSampledHeap  uint64               `json:"max_boundary_heap_alloc_bytes"`
	MaxGoroutines   int                  `json:"max_gate_goroutines"`
	P95Read         time.Duration        `json:"read_p95_ns"`
	P95Write        time.Duration        `json:"write_p95_ns"`
	ReadsPerSec     float64              `json:"reads_per_second"`
	WritesPerSec    float64              `json:"writes_per_second"`
	PagesSHA256     string               `json:"measured_pages_sha256"`
	ExportsSHA256   string               `json:"ordered_exports_sha256"`
	ReferenceSHA256 string               `json:"ordered_reference_pages_sha256"`
	Reference       [][]mixedNextWitness `json:"reference_by_generation_and_case"`
	Baseline        []mixedNextRead      `json:"baseline"`
	Final           []mixedNextRead      `json:"final_after_reopen"`
	Waves           []mixedNextWave      `json:"waves"`
}

// Each wave starts a fixed set of checked readers and one durable writer.
// The four cases have fixed task and cutoff pairs, and each gets exactly
// the old or new generation's complete reference page. Wave barriers bound
// the queue. Reference construction and comparisons are outside wave timing.
func mixedNextRun(t *testing.T, path string, store, reference *stream.Store, policy ingest.Policy, rounds, workers int) mixedNextResult {
	t.Helper()
	cases := mixedNextCases()
	result := mixedNextResult{Mode: "small-independent-full-replay", OS: runtime.GOOS, Arch: runtime.GOARCH,
		Go: runtime.Version(), Procs: runtime.GOMAXPROCS(0), Workers: workers, Cases: cases}
	if reference == nil {
		result.Mode = "scale-copy-event-index"
		// Scale oracle uses the same new copy, at each quiescent generation.
		// Only the small independent fixture checks full replay at every slot.
		reference = store
	}
	full := reference != store
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	result.BeforeBytes = info.Size()
	exports := make([][]byte, rounds+1)
	exportHash := sha256.New()
	for i := range exports {
		exports[i] = mixedNextExport(t, policy, i)
		if i < rounds {
			digest := sha256.Sum256(exports[i])
			_, _ = exportHash.Write(digest[:])
		}
	}
	result.ExportsSHA256 = fmt.Sprintf("%x", exportHash.Sum(nil))
	appendOne := func(store *stream.Store, round int) (stream.Commit, error) {
		commit, err := store.Append("business-approvals", exports[round], historyTime("10:20:00"))
		if err == nil && (commit.Generation != mixedNextBase+uint64(round)+1 || commit.Replayed || commit.Observations != 4) {
			err = fmt.Errorf("unexpected commit: %+v", commit)
		}
		return commit, err
	}
	oracleStart := time.Now()
	expected := make([][]mixedNextRead, rounds+1)
	expected[0] = mixedNextReference(t, reference, cases, mixedNextBase, full)
	if full {
		for i := range rounds {
			if _, err := appendOne(reference, i); err != nil {
				t.Fatal(err)
			}
			expected[i+1] = mixedNextReference(t, reference, cases, mixedNextBase+uint64(i)+1, true)
		}
	}
	result.Oracle = time.Since(oracleStart)
	for i, c := range cases {
		got, err := readMixedNext(t.Context(), store, c, false, false)
		if err != nil || got.Timing.TaskCompactState == "" || got.Timing.TaskBasePackState != "read" {
			t.Fatalf("baseline requires verified compact and packed base: %+v %v", got.Timing, err)
		}
		checkMixedNext(t, got, expected[0][i])
		result.Baseline = append(result.Baseline, got)
	}
	var readTimes, writeTimes []time.Duration
	hash := sha256.New()
	seriesStart := time.Now()
	for i := range rounds {
		wave := mixedNextWave{Reads: make([]mixedNextRead, workers)}
		errs := make([]error, workers+1)
		var ready, done sync.WaitGroup
		ready.Add(workers + 1)
		gate := make(chan struct{})
		for slot := range workers {
			done.Go(func() {
				ready.Done()
				<-gate
				wave.Reads[slot], errs[slot] = readMixedNext(t.Context(), store, cases[slot%len(cases)], false, false)
			})
		}
		done.Go(func() {
			ready.Done()
			<-gate
			start := time.Now()
			wave.Commit, errs[workers] = appendOne(store, i)
			wave.Write = time.Since(start)
		})
		ready.Wait()
		result.MaxGoroutines = max(result.MaxGoroutines, runtime.NumGoroutine())
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		close(gate)
		done.Wait()
		wave.Wall = time.Since(start)
		runtime.ReadMemStats(&after)
		result.Wall += wave.Wall
		result.Allocated += after.TotalAlloc - before.TotalAlloc
		result.GCs += after.NumGC - before.NumGC
		result.MaxSampledHeap = max(result.MaxSampledHeap, before.HeapAlloc, after.HeapAlloc)
		for _, err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		if !full {
			start := time.Now()
			expected[i+1] = mixedNextReference(t, store, cases, wave.Commit.Generation, false)
			result.Oracle += time.Since(start)
		}
		for slot, got := range wave.Reads {
			if got.Generation < mixedNextBase+uint64(i) || got.Generation > wave.Commit.Generation {
				t.Fatalf("wave %d observed generation %d outside its transaction pair", i, got.Generation)
			}
			checkMixedNext(t, got, expected[got.Generation-mixedNextBase][slot%len(cases)])
			_, _ = hash.Write(got.raw)
			_, _ = hash.Write([]byte{'\n'})
			readTimes = append(readTimes, got.Total)
		}
		writeTimes = append(writeTimes, wave.Write)
		result.Waves = append(result.Waves, wave)
	}
	result.SeriesWall = time.Since(seriesStart)
	result.PagesSHA256 = fmt.Sprintf("%x", hash.Sum(nil))
	referenceHash := sha256.New()
	for _, gen := range expected {
		var witnesses []mixedNextWitness
		for _, page := range gen {
			witnesses = append(witnesses, page.mixedNextWitness)
			_, _ = referenceHash.Write(page.raw)
			_, _ = referenceHash.Write([]byte{'\n'})
		}
		result.Reference = append(result.Reference, witnesses)
	}
	result.ReferenceSHA256 = fmt.Sprintf("%x", referenceHash.Sum(nil))
	p95 := func(samples []time.Duration) time.Duration {
		slices.Sort(samples)
		return samples[(95*len(samples)+99)/100-1]
	}
	result.P95Read, result.P95Write = p95(readTimes), p95(writeTimes)
	result.ReadsPerSec = float64(len(readTimes)) / result.Wall.Seconds()
	result.WritesPerSec = float64(len(writeTimes)) / result.Wall.Seconds()

	result.Final, err = finishMixedNext(t.Context(), path, store, policy, exports, expected[rounds], true)
	if err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	result.AfterBytes = info.Size()
	t.Logf("mode=%s waves=%d read=%d p95_read_ms=%.4f p95_write_ms=%.4f reads/s=%.2f writes/s=%.2f bytes=%d->%d alloc=%d gc=%d boundary_heap=%d sha256=%s",
		result.Mode, rounds, len(readTimes), ms(result.P95Read), ms(result.P95Write), result.ReadsPerSec,
		result.WritesPerSec, result.BeforeBytes, result.AfterBytes, result.Allocated, result.GCs, result.MaxSampledHeap, result.PagesSHA256)
	return result
}

// Both mixed harnesses retain the same transactional rollback, authorization,
// restart and redelivery checks. The frozen JSON oracle carries exact page
// and complete report digests; a live reference also carries the page bytes.
func finishMixedNext(ctx context.Context, path string, store *stream.Store, policy ingest.Policy, exports [][]byte, expected []mixedNextRead, exactBytes bool) ([]mixedNextRead, error) {
	rounds := len(exports) - 1
	cases := mixedNextCases()
	// Put a previously unseen native export before a conflicting redelivery.
	// Rollback must undo the first item, its generation and directory seal.
	conflict := bytes.Replace(exports[0], []byte(scaleTask(1)+"/approval"), []byte("different-approval"), 1)
	if commits, err := store.AppendBatch([]stream.Export{{Source: "business-approvals", Data: exports[rounds]},
		{Source: "business-approvals", Data: conflict}}, historyTime("10:20:00")); err == nil || commits != nil || !strings.Contains(err.Error(), "different evidence") {
		return nil, fmt.Errorf("partial batch did not roll back: %+v %v", commits, err)
	}
	if _, err := store.Append("unknown-source", exports[rounds], historyTime("10:20:00")); err == nil {
		return nil, fmt.Errorf("unauthorized source was accepted")
	}
	for i, c := range cases {
		got, err := readMixedNext(ctx, store, c, false, false)
		if err != nil {
			return nil, err
		}
		if err := compareMixedNext(got, expected[i], exactBytes); err != nil {
			return nil, err
		}
	}
	if err := store.Close(); err != nil {
		return nil, err
	}
	reopened, err := stream.OpenForTaskIndex(path, policy, refundScope)
	if err != nil {
		return nil, err
	}
	defer reopened.Close()
	replay, err := reopened.Append("business-approvals", exports[rounds-1], historyTime("10:20:00"))
	if err != nil || !replay.Replayed || replay.Generation != mixedNextBase+uint64(rounds) || replay.Observations != 0 {
		return nil, fmt.Errorf("restart lost redelivery identity: %+v %v", replay, err)
	}
	final := make([]mixedNextRead, 0, len(cases))
	for i, c := range cases {
		got, err := readMixedNext(ctx, reopened, c, false, false)
		if err != nil || got.Timing.TaskCompactState == "" || got.Timing.TaskBasePackState != "" {
			return nil, fmt.Errorf("restart lost compact seal or reused stale base: %+v %v", got.Timing, err)
		}
		if err := compareMixedNext(got, expected[i], exactBytes); err != nil {
			return nil, err
		}
		final = append(final, got)
	}
	// Passing the 64-run journal bound must retain the exact result via
	// ordinary graph extension. Other roots may still use their base block.
	if rounds > 64 && final[0].Timing.Path != "delta" {
		return nil, fmt.Errorf("expected the bounded tail to fall back to checked delta")
	}
	return final, nil
}

func mixedNextLocal(t *testing.T, rounds, workers int) mixedNextResult {
	t.Helper()
	_, policy := readRefundPolicy(t)
	path := filepath.Join(t.TempDir(), "candidate.db")
	store := refundPhaseFixture(t, path, mixedNextBase)
	reference := refundPhaseStore(t, mixedNextBase)
	if _, err := store.RepackTaskDirectory(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RepackTaskBase(t.Context()); err != nil {
		t.Fatal(err)
	}
	return mixedNextRun(t, path, store, reference, policy, rounds, workers)
}

func TestRefundMixedNextChecked(t *testing.T) {
	mixedNextLocal(t, 4, 4)
}

// Opt-in bounded endurance measurement. The local arm creates two new small
// fixtures. The scale arm creates a distinct exclusive copy using the
// existing scale-copy helper, and requires a prepared generation-428 input.
func TestMeasureRefundMixedNext(t *testing.T) {
	out := os.Getenv("CATCHCLAW_REFUND_MIXED_NEXT_SAMPLES")
	if out == "" {
		t.Skip("choose a new JSON sample destination")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("sample destination must be unused")
	}
	_, rounds, err := mixedMeasurementProfile(os.Getenv("CATCHCLAW_REFUND_MIXED_PROFILE"))
	if err != nil {
		t.Fatal(err)
	}
	workers := 4
	switch os.Getenv("CATCHCLAW_REFUND_MIXED_NEXT_READERS") {
	case "", "4":
	case "20":
		workers = 20
	default:
		t.Fatal("choose 4 or 20 readers per wave")
	}
	var result mixedNextResult
	if source := os.Getenv("CATCHCLAW_REFUND_MIXED_NEXT_SOURCE"); source != "" {
		if filepath.Base(os.Getenv("CATCHCLAW_REFUND_TASK_MIXED_COPY")) != "mixed-next-428.db" {
			t.Fatal("scale measurement requires a separate mixed-next-428.db destination")
		}
		path := prepareMixedCopy(t, source)
		_, policy := readRefundPolicy(t)
		store, err := stream.OpenForTaskIndex(path, policy, refundScope)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		base, err := store.Query(t.Context(), scaleTask(0), historyTime("10:10:00"), historyTime("10:10:00"), false)
		if err != nil || base.Generation != mixedNextBase || base.SelectedFacts != 101 ||
			!slices.Contains(base.Report.ReasonCodes, "authorization_revoked_at_attempt") {
			t.Fatalf("scale copy is not the prepared generation-428 fixture: %v", err)
		}
		result = mixedNextRun(t, path, store, nil, policy, rounds, workers)
	} else {
		result = mixedNextLocal(t, rounds, workers)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(append(raw, '\n')); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}
