package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

type continuousMixedConfig struct {
	Readers      int           `json:"readers"`
	Window       time.Duration `json:"reader_window_ns"`
	Interval     time.Duration `json:"writer_interval_ns"`
	HardLimit    time.Duration `json:"hard_limit_ns"`
	MaxReaderOps int           `json:"max_requests_per_reader"`
	WritePhases  bool          `json:"write_phases,omitempty"`
}

// Keep the archived 45-second workload available verbatim. The extended
// profile retains the reader count and 500 ms durable write schedule, with
// sufficient bounded time and requests to cover 216 independent commits.
func mixedMeasurementProfile(profile string) (continuousMixedConfig, int, error) {
	config := continuousMixedConfig{Readers: 20, Window: 45 * time.Second,
		Interval: 500 * time.Millisecond, HardLimit: time.Minute, MaxReaderOps: 4096}
	switch profile {
	case "":
		return config, 72, nil
	case "extended":
		config.Window = 120 * time.Second
		config.HardLimit = 150 * time.Second
		config.MaxReaderOps = 16384
		return config, 216, nil
	default:
		return continuousMixedConfig{}, 0, fmt.Errorf("unknown mixed measurement profile %q", profile)
	}
}

func TestRefundMixedMeasurementProfiles(t *testing.T) {
	legacy, rounds, err := mixedMeasurementProfile("")
	if err != nil || rounds != 72 || legacy.Readers != 20 || legacy.Window != 45*time.Second ||
		legacy.Interval != 500*time.Millisecond || legacy.HardLimit != time.Minute || legacy.MaxReaderOps != 4096 {
		t.Fatalf("archived workload changed: %+v %d %v", legacy, rounds, err)
	}
	extended, rounds, err := mixedMeasurementProfile("extended")
	if err != nil || rounds != 216 || extended.Readers != 20 || extended.Interval != legacy.Interval ||
		extended.Window != 120*time.Second || extended.HardLimit != 150*time.Second || extended.MaxReaderOps != 16384 ||
		time.Duration(rounds)*extended.Interval >= extended.Window {
		t.Fatalf("extended workload differs: %+v %d %v", extended, rounds, err)
	}
	if _, _, err := mixedMeasurementProfile("unsupported"); err == nil {
		t.Fatal("unsupported measurement profile accepted")
	}
}

type continuousMixedRead struct {
	Ready time.Duration `json:"ready_ns"`
	Start time.Duration `json:"start_ns"`
	End   time.Duration `json:"end_ns"`
	Error string        `json:"error,omitempty"`
	mixedNextRead
}

type continuousMixedWrite struct {
	Planned time.Duration        `json:"planned_ns"`
	Start   time.Duration        `json:"start_ns"`
	End     time.Duration        `json:"end_ns"`
	Commit  stream.Commit        `json:"commit"`
	Timing  *stream.AppendTiming `json:"timing,omitempty"`
	Error   string               `json:"error,omitempty"`
}

type continuousMixedResources struct {
	At         time.Duration `json:"at_ns"`
	Heap       uint64        `json:"heap_alloc_bytes"`
	Allocated  uint64        `json:"total_alloc_bytes"`
	GCs        uint32        `json:"gc_cycles"`
	Goroutines int           `json:"goroutines"`
}

func continuousResourceAt(at time.Duration) continuousMixedResources {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	return continuousMixedResources{at, mem.HeapAlloc, mem.TotalAlloc, mem.NumGC, runtime.NumGoroutine()}
}

type continuousMixedStats struct {
	Reads              int           `json:"checked_reads"`
	Writes             int           `json:"committed_writes"`
	P95Read            time.Duration `json:"read_p95_ns"`
	P99Read            time.Duration `json:"read_p99_ns"`
	P95Write           time.Duration `json:"write_p95_ns"`
	P99Write           time.Duration `json:"write_p99_ns"`
	P95ReaderDelay     time.Duration `json:"reader_ready_to_start_p95_ns"`
	P95WriterDelay     time.Duration `json:"writer_planned_to_start_p95_ns"`
	ReadsPerSec        float64       `json:"reads_per_second"`
	WritesPerSec       float64       `json:"writes_per_second"`
	OverlappingReads   int           `json:"reads_overlapping_a_write"`
	OverlappingWrites  int           `json:"writes_overlapping_a_read"`
	OldOverlapPairs    int           `json:"old_generation_overlap_pairs"`
	NewOverlapPairs    int           `json:"new_generation_overlap_pairs"`
	OtherOverlapPairs  int           `json:"other_generation_overlap_pairs"`
	BoundaryTiePairs   int           `json:"boundary_tie_pairs"`
	ReadsPerGeneration []int         `json:"reads_per_generation_from_428"`
	ReadsPerWrite      []int         `json:"overlapping_reads_per_write"`
	CappedReaders      int           `json:"readers_hitting_request_cap"`
	Allocated          uint64        `json:"allocated_bytes"`
	GCs                uint32        `json:"gc_cycles"`
	MaxHeap            uint64        `json:"max_sampled_heap_alloc_bytes"`
	MaxGoroutines      int           `json:"max_sampled_goroutines"`
}

type continuousMixedResult struct {
	Mode           string                     `json:"mode"`
	OS             string                     `json:"os"`
	Arch           string                     `json:"arch"`
	Go             string                     `json:"go"`
	Procs          int                        `json:"gomaxprocs"`
	Config         continuousMixedConfig      `json:"config"`
	Wall           time.Duration              `json:"measured_wall_ns"`
	Cases          []mixedNextCase            `json:"cases"`
	OracleInputSHA string                     `json:"oracle_input_sha256,omitempty"`
	ExportsSHA     string                     `json:"ordered_exports_sha256"`
	ReferenceSHA   string                     `json:"ordered_reference_pages_sha256"`
	Reference      [][]mixedNextWitness       `json:"reference_by_generation_and_case"`
	BeforeBytes    int64                      `json:"database_before_bytes"`
	AfterBytes     int64                      `json:"database_after_bytes"`
	Baseline       []mixedNextRead            `json:"baseline"`
	Final          []mixedNextRead            `json:"final_after_reopen"`
	Reads          [][]continuousMixedRead    `json:"reads_by_worker"`
	Writes         []continuousMixedWrite     `json:"writes"`
	Resources      []continuousMixedResources `json:"resources"`
	Stats          continuousMixedStats       `json:"stats"`
	Failure        string                     `json:"failure,omitempty"`
}

func continuousPercentile(samples []time.Duration, rank int) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	slices.Sort(samples)
	return samples[(rank*len(samples)+99)/100-1]
}

// A read can see any generation committed within its recorded interval.
// A generation committed before its start is a lower bound; a write whose
// operation had not started by its end could not have been visible yet.
func accountContinuousRead(row continuousMixedRead, writes []continuousMixedWrite, stats *continuousMixedStats) error {
	low, high := uint64(mixedNextBase), uint64(mixedNextBase)
	overlapped := false
	for i, write := range writes {
		if write.Error != "" {
			break
		}
		gen := write.Commit.Generation
		// Two concurrent operations can receive the same clock tick.
		// Only a strictly earlier writer end proves the commit preceded
		// this read. Equal boundaries retain both possible orderings.
		if write.End < row.Start {
			low = gen
		}
		if write.Start <= row.End {
			high = gen
		}
		if row.Start < write.End && write.Start < row.End {
			overlapped = true
			stats.ReadsPerWrite[i]++
			switch row.Generation {
			case gen - 1:
				stats.OldOverlapPairs++
			case gen:
				stats.NewOverlapPairs++
			default:
				stats.OtherOverlapPairs++
			}
		}
		if write.End == row.Start || write.Start == row.End {
			stats.BoundaryTiePairs++
		}
	}
	if row.Generation < low || row.Generation > high {
		return fmt.Errorf("generation %d outside actual read interval bounds %d..%d", row.Generation, low, high)
	}
	stats.ReadsPerGeneration[row.Generation-mixedNextBase]++
	if overlapped {
		stats.OverlappingReads++
	}
	return nil
}

func validContinuousWritePhases(row continuousMixedWrite) bool {
	timing := row.Timing
	if timing == nil || timing.Outcome != "committed" || timing.CommitStats == nil {
		return false
	}
	phases := []time.Duration{timing.Normalize, timing.Enter, timing.Metadata, timing.Persist, timing.Publish, timing.Carry, timing.Finalize}
	var total time.Duration
	for _, phase := range phases {
		if phase < 0 {
			return false
		}
		total += phase
	}
	stats := timing.CommitStats
	return total <= row.End-row.Start && stats.Rebalance >= 0 && stats.Spill >= 0 && stats.Write >= 0 &&
		stats.Rebalance+stats.Spill+stats.Write <= timing.Finalize &&
		stats.AllocatedPages > 0 && stats.AllocatedBytes > 0 && stats.Writes >= 2
}

func summarizeContinuous(result *continuousMixedResult, rounds int) error {
	stats := &result.Stats
	stats.ReadsPerGeneration = make([]int, rounds+1)
	stats.ReadsPerWrite = make([]int, len(result.Writes))
	var reads, writes, readerDelay, writerDelay []time.Duration
	var failure error
	for i, row := range result.Writes {
		if row.Error != "" {
			failure = fmt.Errorf("write %d: %s", i, row.Error)
			break
		}
		stats.Writes++
		if result.Config.WritePhases && !validContinuousWritePhases(row) {
			failure = errors.Join(failure, fmt.Errorf("write %d lacks valid per-transaction phase evidence", i))
		}
		writes = append(writes, row.End-row.Start)
		writerDelay = append(writerDelay, row.Start-row.Planned)
	}
	for worker, rows := range result.Reads {
		if len(rows) == result.Config.MaxReaderOps {
			stats.CappedReaders++
		}
		for _, row := range rows {
			if row.Error != "" {
				failure = fmt.Errorf("reader %d: %s", worker, row.Error)
				continue
			}
			if err := accountContinuousRead(row, result.Writes, stats); err != nil {
				failure = err
				continue
			}
			stats.Reads++
			reads = append(reads, row.Total)
			readerDelay = append(readerDelay, row.Start-row.Ready)
		}
	}
	for _, count := range stats.ReadsPerWrite {
		if count != 0 {
			stats.OverlappingWrites++
		}
	}
	stats.P95Read, stats.P99Read = continuousPercentile(reads, 95), continuousPercentile(reads, 99)
	stats.P95Write, stats.P99Write = continuousPercentile(writes, 95), continuousPercentile(writes, 99)
	stats.P95ReaderDelay = continuousPercentile(readerDelay, 95)
	stats.P95WriterDelay = continuousPercentile(writerDelay, 95)
	stats.ReadsPerSec = float64(stats.Reads) / result.Wall.Seconds()
	stats.WritesPerSec = float64(stats.Writes) / result.Wall.Seconds()
	for _, resource := range result.Resources {
		stats.MaxHeap = max(stats.MaxHeap, resource.Heap)
		stats.MaxGoroutines = max(stats.MaxGoroutines, resource.Goroutines)
	}
	first, last := result.Resources[0], result.Resources[len(result.Resources)-1]
	stats.Allocated, stats.GCs = last.Allocated-first.Allocated, last.GCs-first.GCs
	if failure != nil {
		return failure
	}
	if stats.Writes != rounds || result.Wall < result.Config.Window || result.Wall > result.Config.HardLimit || stats.CappedReaders != 0 ||
		result.Writes[rounds-1].End >= result.Config.Window || stats.ReadsPerGeneration[0] == 0 ||
		stats.ReadsPerGeneration[rounds] == 0 || stats.OverlappingReads == 0 {
		return fmt.Errorf("continuous workload incomplete within its declared limits")
	}
	return nil
}

// One closed-loop request per reader is outstanding at a time. There is a
// single scheduled writer, so no unbounded arrival queue or write backlog.
// The gate defines a shared monotonic time origin. Oracle generation and all
// rollback/restart checks stay outside this measured window.
func runMixedContinuous(t *testing.T, path string, store *stream.Store, policy ingest.Policy,
	oracle mixedContinuousOracle, config continuousMixedConfig) (continuousMixedResult, error) {
	t.Helper()
	rounds := len(oracle.Exports) - 1
	cases := mixedNextCases()
	result := continuousMixedResult{Mode: "small-independent-full-replay", OS: runtime.GOOS, Arch: runtime.GOARCH,
		Go: runtime.Version(), Procs: runtime.GOMAXPROCS(0), Cases: cases, Config: config,
		OracleInputSHA: oracle.InputSHA256, ExportsSHA: oracle.ExportsSHA256, ReferenceSHA: oracle.ReferenceSHA256}
	if !oracle.ExactBytes {
		result.Mode = "scale-frozen-wave-oracle"
	}
	for _, pages := range oracle.Pages {
		var witnesses []mixedNextWitness
		for _, page := range pages {
			witnesses = append(witnesses, page.mixedNextWitness)
		}
		result.Reference = append(result.Reference, witnesses)
	}
	info, err := os.Stat(path)
	if err != nil {
		return result, err
	}
	result.BeforeBytes = info.Size()
	for slot, c := range cases {
		page, err := readMixedNext(t.Context(), store, c, false, false)
		if err != nil || page.Timing.TaskCompactState == "" || page.Timing.TaskBasePackState != "read" {
			return result, fmt.Errorf("baseline requires checked compact and packed base: %v", err)
		}
		if err := compareMixedNext(page, oracle.Pages[0][slot], oracle.ExactBytes); err != nil {
			return result, err
		}
		result.Baseline = append(result.Baseline, page)
	}

	result.Reads = make([][]continuousMixedRead, config.Readers)
	var ready, done sync.WaitGroup
	ready.Add(config.Readers + 1)
	gate := make(chan struct{})
	var origin time.Time
	var ctx context.Context
	var cancel context.CancelFunc
	for worker := range config.Readers {
		done.Go(func() {
			ready.Done()
			<-gate
			slot := worker % len(cases)
			var last time.Duration
			for range config.MaxReaderOps {
				start := time.Since(origin)
				if start >= config.Window || ctx.Err() != nil {
					return
				}
				row := continuousMixedRead{Ready: last, Start: start}
				page, err := readMixedNext(ctx, store, cases[slot], false, false)
				row.End = time.Since(origin)
				if err == nil {
					if page.Generation < mixedNextBase || page.Generation > mixedNextBase+uint64(rounds) {
						err = fmt.Errorf("unexpected generation %d", page.Generation)
					} else {
						err = compareMixedNext(page, oracle.Pages[page.Generation-mixedNextBase][slot], oracle.ExactBytes)
					}
				}
				page.raw = nil // keep the measured fingerprints, not every page allocation
				row.mixedNextRead = page
				if err != nil {
					row.Error = err.Error()
				}
				result.Reads[worker] = append(result.Reads[worker], row)
				if err != nil {
					cancel()
					return
				}
				last = row.End
			}
		})
	}
	done.Go(func() {
		ready.Done()
		<-gate
		for i := range rounds {
			planned := time.Duration(i+1) * config.Interval
			timer := time.NewTimer(time.Until(origin.Add(planned)))
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if ctx.Err() != nil {
				return
			}
			row := continuousMixedWrite{Planned: planned, Start: time.Since(origin)}
			if config.WritePhases {
				row.Timing = &stream.AppendTiming{}
			}
			commit, err := appendContinuousExport(store, oracle.Exports[i], i, row.Timing)
			row.End, row.Commit = time.Since(origin), commit
			if err != nil {
				row.Error = err.Error()
			}
			result.Writes = append(result.Writes, row)
			if err != nil {
				cancel()
				return
			}
		}
	})
	ready.Wait()
	result.Resources = append(result.Resources, continuousResourceAt(0))
	origin = time.Now()
	ctx, cancel = context.WithDeadline(t.Context(), origin.Add(config.HardLimit))
	defer cancel()
	samplingDone, samplingStop := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(samplingDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				result.Resources = append(result.Resources, continuousResourceAt(time.Since(origin)))
			case <-samplingStop:
				return
			}
		}
	}()
	close(gate)
	done.Wait()
	result.Wall = time.Since(origin)
	close(samplingStop)
	<-samplingDone
	result.Resources = append(result.Resources, continuousResourceAt(result.Wall))
	measurementErr := summarizeContinuous(&result, rounds)
	// A completed write series still has a useful final durability witness
	// when its measured timing or interval validation missed a condition.
	if result.Stats.Writes == rounds {
		result.Final, err = finishMixedNext(t.Context(), path, store, policy, oracle.Exports, oracle.Pages[rounds], oracle.ExactBytes)
		measurementErr = errors.Join(measurementErr, err)
	}
	info, err = os.Stat(path)
	if err != nil {
		return result, errors.Join(measurementErr, err)
	}
	result.AfterBytes = info.Size()
	return result, measurementErr
}

// The opt-in measurement creates its own two local stores, or copies the
// explicitly named prepared scale source only after validating the oracle.
// Its only external input is the user's local, frozen synthetic evidence.
func TestMeasureRefundMixedContinuous(t *testing.T) {
	out := os.Getenv("CATCHCLAW_REFUND_MIXED_CONTINUOUS_SAMPLES")
	if out == "" {
		t.Skip("choose a fresh JSON destination for the bounded continuous measurement")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("sample destination must be unused")
	}
	writePhases := os.Getenv("CATCHCLAW_REFUND_MIXED_WRITE_PHASES")
	if writePhases != "" && writePhases != "1" {
		t.Fatal("set CATCHCLAW_REFUND_MIXED_WRITE_PHASES=1 to record per-write phase evidence")
	}
	config, rounds, err := mixedMeasurementProfile(os.Getenv("CATCHCLAW_REFUND_MIXED_PROFILE"))
	if err != nil {
		t.Fatal(err)
	}
	config.WritePhases = writePhases == "1"
	_, policy := readRefundPolicy(t)
	var oracle mixedContinuousOracle
	var path string
	var store *stream.Store
	if source := os.Getenv("CATCHCLAW_REFUND_MIXED_CONTINUOUS_SOURCE"); source != "" {
		oracle = loadContinuousOracle(t, os.Getenv("CATCHCLAW_REFUND_MIXED_CONTINUOUS_ORACLE"),
			os.Getenv("CATCHCLAW_REFUND_MIXED_CONTINUOUS_ORACLE_SHA256"), policy, rounds)
		if filepath.Base(os.Getenv("CATCHCLAW_REFUND_TASK_MIXED_COPY")) != "mixed-continuous-428.db" {
			t.Fatal("continuous measurement requires a new mixed-continuous-428.db destination")
		}
		path = prepareMixedCopy(t, source)
		var err error
		store, err = stream.OpenForTaskIndex(path, policy, refundScope)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		base, err := store.Query(t.Context(), scaleTask(0), historyTime("10:10:00"), historyTime("10:10:00"), false)
		if err != nil || base.Generation != mixedNextBase || base.SelectedFacts != 101 ||
			!slices.Contains(base.Report.ReasonCodes, "authorization_revoked_at_attempt") {
			t.Fatalf("scale copy is not the prepared generation-428 fixture: %v", err)
		}
	} else {
		path = filepath.Join(t.TempDir(), "continuous.db")
		store = refundPhaseFixture(t, path, mixedNextBase)
		if _, err := store.RepackTaskDirectory(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := store.RepackTaskBase(t.Context()); err != nil {
			t.Fatal(err)
		}
		reference := refundPhaseStore(t, mixedNextBase)
		oracle = buildContinuousOracle(t, reference, policy, rounds)
		if err := reference.Close(); err != nil {
			t.Fatal(err)
		}
	}
	result, err := runMixedContinuous(t, path, store, policy, oracle, config)
	if err != nil {
		result.Failure = err.Error()
	}
	// Retain timed samples even if a deadline, an abnormal generation or a
	// final rollback/restart check failed.
	file, outputErr := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if outputErr != nil {
		t.Fatal(outputErr)
	}
	if outputErr := json.NewEncoder(file).Encode(result); outputErr != nil {
		_ = file.Close()
		t.Fatal(outputErr)
	}
	if outputErr := file.Close(); outputErr != nil {
		t.Fatal(outputErr)
	}
	stats := result.Stats
	t.Logf("mode=%s wall=%s reads=%d writes=%d read_p95_ms=%.4f read_p99_ms=%.4f write_p95_ms=%.4f write_p99_ms=%.4f reads/s=%.2f writes/s=%.2f overlapped_read=%d overlapped_write=%d old_pairs=%d new_pairs=%d other_pairs=%d",
		result.Mode, result.Wall, stats.Reads, stats.Writes, ms(stats.P95Read), ms(stats.P99Read), ms(stats.P95Write), ms(stats.P99Write),
		stats.ReadsPerSec, stats.WritesPerSec, stats.OverlappingReads, stats.OverlappingWrites, stats.OldOverlapPairs, stats.NewOverlapPairs, stats.OtherOverlapPairs)
	if err != nil {
		t.Fatal(err)
	}
}

func TestRefundMixedContinuousWritePhaseWitness(t *testing.T) {
	_, policy := readRefundPolicy(t)
	store := refundPhaseStore(t, mixedNextBase)
	exports, _ := continuousExports(t, policy, 1)
	row := continuousMixedWrite{Timing: &stream.AppendTiming{}}
	start := time.Now()
	commit, err := appendContinuousExport(store, exports[0], 0, row.Timing)
	row.End, row.Commit = time.Since(start), commit
	if err != nil || !validContinuousWritePhases(row) {
		t.Fatal("local durable write lacks valid diagnostic evidence", row, err)
	}
	raw, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("write phase witness=%s", raw)
	var decoded continuousMixedWrite
	if err := json.Unmarshal(raw, &decoded); err != nil || !validContinuousWritePhases(decoded) || decoded.Commit != row.Commit {
		t.Fatal("raw sample lost durable phase evidence", decoded, err)
	}
	decoded.Timing.Outcome = "replayed"
	if validContinuousWritePhases(decoded) {
		t.Fatal("timing from a replay was accepted as a durable write")
	}
	decoded.Timing.Outcome, decoded.Timing.Finalize = "committed", decoded.End+time.Second
	if validContinuousWritePhases(decoded) {
		t.Fatal("phase evidence beyond the actual write interval was accepted")
	}
	decoded.Timing = nil
	if validContinuousWritePhases(decoded) {
		t.Fatal("missing diagnostic evidence was accepted")
	}
}

func TestRefundMixedContinuousIntervalAccounting(t *testing.T) {
	stats := continuousMixedStats{ReadsPerGeneration: make([]int, 3), ReadsPerWrite: make([]int, 2)}
	writes := []continuousMixedWrite{
		{Start: 10, End: 20, Commit: stream.Commit{Generation: 429}},
		{Start: 30, End: 40, Commit: stream.Commit{Generation: 430}},
	}
	for _, sample := range []struct {
		start, end time.Duration
		generation uint64
	}{{5, 15, 428}, {15, 35, 429}, {32, 42, 430}} {
		read := continuousMixedRead{Start: sample.start, End: sample.end}
		read.Generation = sample.generation
		if err := accountContinuousRead(read, writes, &stats); err != nil {
			t.Fatal(err)
		}
	}
	if stats.OverlappingReads != 3 || stats.OldOverlapPairs != 2 || stats.NewOverlapPairs != 2 ||
		stats.OtherOverlapPairs != 0 || !slices.Equal(stats.ReadsPerGeneration, []int{1, 1, 1}) ||
		!slices.Equal(stats.ReadsPerWrite, []int{2, 2}) {
		t.Fatalf("incorrect overlap accounting: %+v", stats)
	}
	tied := continuousMixedRead{Start: 20, End: 25}
	tied.Generation = 428
	if err := accountContinuousRead(tied, writes, &stats); err != nil || stats.BoundaryTiePairs != 1 {
		t.Fatalf("a simultaneous clock tick cannot determine operation order: %v %+v", err, stats)
	}
	invalid := continuousMixedRead{Start: 21, End: 25}
	invalid.Generation = 428
	if err := accountContinuousRead(invalid, writes, &stats); err == nil {
		t.Fatal("accepted a generation older than the completed commit")
	}
}

func TestRefundMixedContinuousRequestCap(t *testing.T) {
	result := continuousMixedResult{
		Config: continuousMixedConfig{Readers: 1, Window: 10, HardLimit: 20, MaxReaderOps: 3},
		Wall:   10,
		Writes: []continuousMixedWrite{{Planned: 3, Start: 3, End: 6, Commit: stream.Commit{Generation: 429}}},
		Reads: [][]continuousMixedRead{{
			{Start: 1, End: 4, mixedNextRead: mixedNextRead{mixedNextWitness: mixedNextWitness{Generation: 428}}},
			{Start: 6, End: 10, mixedNextRead: mixedNextRead{mixedNextWitness: mixedNextWitness{Generation: 429}}},
		}},
		Resources: []continuousMixedResources{{At: 0}, {At: 10}},
	}
	capped := result
	capped.Config.MaxReaderOps = 2
	if err := summarizeContinuous(&result, 1); err != nil {
		t.Fatalf("otherwise complete reader window rejected: %v", err)
	}
	// Even at exactly the declared window boundary, reaching the maximum
	// request count must retain the cap failure for comparable workloads.
	if err := summarizeContinuous(&capped, 1); err == nil || capped.Stats.CappedReaders != 1 {
		t.Fatalf("request-cap run accepted: %v, %+v", err, capped.Stats)
	}
}
