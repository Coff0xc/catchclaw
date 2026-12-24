package cli

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	bolt "go.etcd.io/bbolt"
)

type taskSample struct {
	stream.QueryTiming
	Total      time.Duration     `json:"total_ns"`
	Hash       [sha256.Size]byte `json:"-"`
	generation uint64
}

// The original 500 requests and the first 20 warmups stay in the same order.
// Keeping each phase as one array makes the raw samples compact and joinable
// by slot. The response fingerprint includes each full report digest.
type taskSamples struct {
	Mode           string          `json:"mode"`
	Workers        int             `json:"workers"`
	Go             string          `json:"go"`
	Procs          int             `json:"gomaxprocs"`
	FileBytes      int64           `json:"database_bytes"`
	Open           time.Duration   `json:"open_ns"`
	Preload        time.Duration   `json:"preload_ns"`
	PreloadBytes   int64           `json:"preload_bytes"`
	First          taskSample      `json:"first_query"`
	Warmup         time.Duration   `json:"warmup_20_ns"`
	Wall           time.Duration   `json:"wall_ns"`
	BytesPerQuery  uint64          `json:"mean_alloc_bytes"`
	ResponseDigest string          `json:"pages_sha256"`
	Total          []time.Duration `json:"total_ns"`
	Sources        []time.Duration `json:"sources_ns"`
	Relationships  []time.Duration `json:"relationships_ns"`
	Evaluation     []time.Duration `json:"evaluation_ns"`
	Mixed          *mixedSamples   `json:"mixed,omitempty"`
}

func (s *taskSamples) collect(rows []taskSample) {
	hash := sha256.New()
	for _, row := range rows {
		_, _ = hash.Write(row.Hash[:])
		s.Total = append(s.Total, row.Total)
		s.Sources = append(s.Sources, row.Sources)
		s.Relationships = append(s.Relationships, row.Relationships)
		s.Evaluation = append(s.Evaluation, row.Evaluation)
		if s.Mixed != nil {
			s.Mixed.Generations = append(s.Mixed.Generations, row.generation)
			s.Mixed.Paths = append(s.Mixed.Paths, row.Path)
		}
	}
	s.ResponseDigest = fmt.Sprintf("%x", hash.Sum(nil))
}

// TestMeasureRefundTaskIndex uses the same fixture and task sequence as
// TestRemeasureRefundStreamReads. Only build writes the specified DB.
// Mixed measurements write a new, exclusively created copy.
func TestMeasureRefundTaskIndex(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_TASK_DB")
	if path == "" {
		t.Skip("set CATCHCLAW_REFUND_TASK_DB to a local copy of the synthetic refund database")
	}
	mode := os.Getenv("CATCHCLAW_REFUND_TASK_MODE")
	_, policy := readRefundPolicy(t)
	if mode == "build" {
		start := time.Now()
		store, err := stream.OpenForTaskIndex(path, policy, refundScope)
		if err != nil {
			t.Fatal(err)
		}
		report, err := store.BuildTaskIndex(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		t.Logf("build_ms=%.3f %+v", ms(time.Since(start)), report)
		return
	}
	if mode == "inspect" {
		store, err := stream.Open(path, policy, refundScope, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		inspectTaskEvidence(t, path)
		return
	}
	if !slices.Contains([]string{"event", "block", "segment", "preloaded", "replay", "fanout", "mixed", "waves", "after", "after-segment", "after-replay"}, mode) {
		t.Fatal("choose build, inspect, event, block, segment, preloaded, replay, fanout, mixed, waves, after, after-segment or after-replay in CATCHCLAW_REFUND_TASK_MODE")
	}
	replay := mode == "replay" || mode == "after-replay"
	pathOut := os.Getenv("CATCHCLAW_REFUND_TASK_SAMPLES")
	if !replay && mode != "fanout" {
		if _, err := os.Lstat(pathOut); pathOut == "" || !os.IsNotExist(err) {
			t.Fatal("set CATCHCLAW_REFUND_TASK_SAMPLES to a new file")
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	const workers, perWorker = 20, 25
	results := taskSamples{Mode: mode, Workers: workers, Procs: runtime.GOMAXPROCS(0), Go: runtime.Version(), FileBytes: info.Size()}
	var changes [][]byte
	switch mode {
	case "mixed", "waves":
		changes = mixedExports(t, policy)
		start := time.Now()
		path = prepareMixedCopy(t, path)
		results.Mixed = &mixedSamples{Copy: time.Since(start)}
	case "after", "after-segment":
		results.Mixed = &mixedSamples{}
	}
	start := time.Now()
	var reader *stream.Store
	if len(changes) > 0 {
		reader, err = stream.OpenForTaskIndex(path, policy, refundScope)
	} else {
		reader, err = stream.Open(path, policy, refundScope, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	results.Open = time.Since(start)
	if mode == "fanout" {
		measureTaskIndexFanout(t, reader)
		return
	}
	if mode == "preloaded" {
		begin := time.Now()
		results.PreloadBytes, err = reader.PreloadTaskIndex(t.Context(), 256<<20)
		if err != nil {
			t.Fatal(err)
		}
		results.Preload = time.Since(begin)
	}
	ctx := t.Context()
	at := historyTime("10:10:00")
	read := func(row *taskSample, id int) error {
		task := scaleTask(id)
		begin := time.Now()
		result, err := reader.QueryWithOptions(ctx, task, at, at, stream.QueryOptions{
			EventOnly: mode == "event", ReadSegments: mode == "segment" || mode == "after-segment", CompareFull: replay, Timing: &row.QueryTiming,
		})
		if err != nil {
			return err
		}
		row.generation = result.Generation
		path, count := mode, 100
		if mode == "replay" {
			path = "block"
		}
		if results.Mixed != nil || mode == "after-replay" {
			path, count, err = mixedExpectation(id, result)
			if err != nil {
				return err
			}
			if mode == "after-segment" && path == "block" {
				path = "segment"
			}
			if len(changes) == 0 && result.Generation != mixedBase+mixedWrites {
				return fmt.Errorf("missing writes at generation %d", result.Generation)
			}
		}
		if result.ComparedFullReplay != replay || !expectedMixedPath(path, row.Path) {
			return fmt.Errorf("unexpected path for %s: %s", task, row.Path)
		}
		page, err := result.FirstPage()
		if err != nil {
			return err
		}
		if page.Decision != "violated" || len(page.Evidence) != 50 || !page.MoreEvidence || page.RootTaskID != task ||
			page.TransactionCount != 32 || page.GrossMinor == nil || *page.GrossMinor != 3200 || result.SelectedFacts != count {
			return fmt.Errorf("unexpected refund page for %s: %s, %d transactions, %d observations", task,
				page.Decision, page.TransactionCount, result.SelectedFacts)
		}
		raw, err := json.Marshal(page)
		row.Total = time.Since(begin)
		row.Hash = sha256.Sum256(raw)
		return err
	}
	if err := read(&results.First, 0); err != nil {
		t.Fatal(err)
	}
	t.Logf("mode=%s open_ms=%.3f preload_ms=%.3f preload_bytes=%d first_ms=%.3f first_page_sha256=%x",
		mode, ms(results.Open), ms(results.Preload), results.PreloadBytes, ms(results.First.Total), results.First.Hash)
	if replay {
		t.Logf("full_replay_match=true generation=%d path=%s", results.First.generation, results.First.Path)
		return
	}
	start = time.Now()
	for i := range workers {
		if err := read(&taskSample{}, (17+i*7919)%10000); err != nil {
			t.Fatal(err)
		}
	}
	results.Warmup = time.Since(start)
	rows := make([]taskSample, workers*perWorker)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	// A single continuous burst can finish before the first durable commit.
	// In waves mode every reader competes with one write per generation.
	rounds := 1
	if mode == "waves" {
		rounds = perWorker
	}
	for round := range rounds {
		var ready, done sync.WaitGroup
		ready.Add(workers)
		gate := make(chan struct{})
		errs := make([]error, workers)
		if len(changes) > 0 {
			ready.Add(1)
			errs = append(errs, nil)
			done.Go(func() {
				ready.Done()
				<-gate
				errs[workers] = results.Mixed.append(reader, changes[round*len(changes)/rounds:(round+1)*len(changes)/rounds])
			})
		}
		for worker := range workers {
			done.Go(func() {
				ready.Done()
				<-gate
				for i := round * perWorker / rounds; i < (round+1)*perWorker/rounds; i++ {
					slot := worker*perWorker + i
					if err := read(&rows[slot], (17+slot*7919)%10000); err != nil {
						errs[worker] = err
						return
					}
					if mode == "waves" && rows[slot].generation != mixedBase+uint64(round) && rows[slot].generation != mixedBase+uint64(round)+1 {
						errs[worker] = fmt.Errorf("generation %d outside write round %d", rows[slot].generation, round)
						return
					}
				}
			})
		}
		ready.Wait()
		start = time.Now()
		close(gate)
		done.Wait()
		results.Wall += time.Since(start)
		for _, err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	runtime.ReadMemStats(&after)
	results.BytesPerQuery = (after.TotalAlloc - before.TotalAlloc) / uint64(len(rows))
	results.collect(rows)
	if len(changes) > 0 {
		checkMixedResults(t, reader)
	}
	raw, err := json.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(pathOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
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
	p95 := func(samples []time.Duration) float64 {
		slices.Sort(samples)
		return ms(samples[len(samples)*95/100-1])
	}
	t.Logf("mode=%s queries=%d p95_ms=%.3f relationships_p95_ms=%.3f rules_p95_ms=%.3f wall_ms=%.3f bytes_per_query=%d pages_sha256=%s",
		mode, len(rows), p95(results.Total), p95(results.Relationships), p95(results.Evaluation), ms(results.Wall), results.BytesPerQuery, results.ResponseDigest)
}

// Hash the ordered fact key, value length and original observation bytes, so
// the source before indexing and the prepared database can be compared even
// though their page allocations legitimately differ.
func inspectTaskEvidence(t *testing.T, path string) {
	t.Helper()
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	hash := sha256.New()
	var count, total, allocated int64
	if err := db.View(func(tx *bolt.Tx) error {
		if delta := tx.Bucket([]byte("refund-stream/v1")).Get([]byte("refund-task-delta/v1")); len(delta) >= 16 {
			t.Logf("task_delta_bytes=%d base=%d through=%d delta_sha256=%x", len(delta), binary.BigEndian.Uint64(delta), binary.BigEndian.Uint64(delta[8:]), sha256.Sum256(delta))
		}
		if tail := tx.Bucket([]byte("refund-stream/v1")).Get([]byte("refund-task-runs/v1")); len(tail) > 0 {
			t.Logf("task_runs_bytes=%d task_runs_sha256=%x", len(tail), sha256.Sum256(tail))
		}
		for _, name := range []string{"refund-task-blocks/v1", "refund-task-directory/v1"} {
			if b := tx.Bucket([]byte(name)); b != nil {
				stats := b.Stats()
				allocated += int64(stats.BranchAlloc + stats.LeafAlloc)
			}
		}
		return tx.Bucket([]byte("observations")).ForEach(func(key, raw []byte) error {
			var size [8]byte
			binary.BigEndian.PutUint64(size[:], uint64(len(raw)))
			_, _ = hash.Write(key)
			_, _ = hash.Write(size[:])
			_, _ = hash.Write(raw)
			count++
			total += int64(len(raw))
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("observations=%d serialized_bytes=%d index_page_bytes=%d facts_sha256=%x", count, total, allocated, hash.Sum(nil))
}

func measureTaskIndexFanout(t *testing.T, reader *stream.Store) {
	t.Helper()
	at := historyTime("10:10:00")
	const want = "babc0c882e06d4d5b683468055c2496aae0c273bd880b534fede7e5183a6a822"
	var events, blocks, packets []time.Duration
	var root *os.Root
	if path := os.Getenv("CATCHCLAW_REFUND_TASK_PACKETS"); path != "" {
		var err error
		root, err = os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
	}
	_, policy := readRefundPolicy(t)
	query := inventory.Query{TenantID: policy.TenantID, Region: policy.Region, Scope: refundScope, At: at}
	packetCount := 0
	legacy := func() {
		if root == nil {
			return
		}
		start := time.Now()
		batches, selection, err := ingest.LoadPacketsAt(root, policy, policy.Region, refundScope, at, true)
		if err != nil || selection.Mode != "indexed" || selection.Candidates != 7 {
			t.Fatalf("unexpected packet selection: %+v %v", selection, err)
		}
		packetCount = selection.Packets
		report, err := verification.AnalyzeBehavior(t.Context(), query, at, "T-17", policy, batches)
		if err != nil {
			t.Fatal(err)
		}
		raw := encodeRefundReport(t, report)
		packets = append(packets, time.Since(start))
		if len(raw) != 10326 || fmt.Sprintf("%x", sha256.Sum256(raw)) != want {
			t.Fatal("packet report changed")
		}
	}
	measure := func(eventOnly, compare bool) time.Duration {
		var profile stream.QueryTiming
		start := time.Now()
		got, err := reader.QueryWithOptions(t.Context(), "T-17", at, at, stream.QueryOptions{
			EventOnly: eventOnly, CompareFull: compare, Timing: &profile,
		})
		if err != nil {
			t.Fatal(err)
		}
		raw := encodeRefundReport(t, got.Report)
		elapsed := time.Since(start)
		if (eventOnly && profile.Path != "event") || (!eventOnly && profile.Path != "block") ||
			len(raw) != 10326 || fmt.Sprintf("%x", sha256.Sum256(raw)) != want {
			t.Fatalf("fanout result mismatch via %s", profile.Path)
		}
		return elapsed
	}
	measure(true, true)
	measure(false, true)
	legacy()
	packets = nil
	for i := range 5 {
		if i%2 == 0 {
			legacy()
			events, blocks = append(events, measure(true, false)), append(blocks, measure(false, false))
		} else {
			blocks, events = append(blocks, measure(false, false)), append(events, measure(true, false))
			legacy()
		}
	}
	t.Logf("fanout report_sha256=%s packets=%d packet_ns=%v event_ns=%v block_ns=%v", want, packetCount, nanoseconds(packets), nanoseconds(events), nanoseconds(blocks))
	// Windows individual reads can be shorter than the timer resolution.
	// Report both the individual timings above and unrounded totals below.
	for _, eventOnly := range []bool{true, false} {
		start := time.Now()
		for range 100 {
			measure(eventOnly, false)
		}
		t.Logf("fanout event_only=%t reads=100 total_ns=%d", eventOnly, time.Since(start).Nanoseconds())
	}
}
