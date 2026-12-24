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
	Total time.Duration     `json:"total_ns"`
	Hash  [sha256.Size]byte `json:"-"`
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
}

func (s *taskSamples) collect(rows []taskSample) {
	hash := sha256.New()
	for _, row := range rows {
		_, _ = hash.Write(row.Hash[:])
		s.Total = append(s.Total, row.Total)
		s.Sources = append(s.Sources, row.Sources)
		s.Relationships = append(s.Relationships, row.Relationships)
		s.Evaluation = append(s.Evaluation, row.Evaluation)
	}
	s.ResponseDigest = fmt.Sprintf("%x", hash.Sum(nil))
}

// TestMeasureRefundTaskIndex uses the same fixture and task sequence as
// TestRemeasureRefundStreamReads. Only the explicit build mode writes the DB.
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
	if !slices.Contains([]string{"event", "block", "preloaded", "replay", "fanout"}, mode) {
		t.Fatal("choose build, inspect, event, block, preloaded, replay or fanout in CATCHCLAW_REFUND_TASK_MODE")
	}
	pathOut := os.Getenv("CATCHCLAW_REFUND_TASK_SAMPLES")
	if mode != "replay" && mode != "fanout" {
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
	start := time.Now()
	reader, err := stream.Open(path, policy, refundScope, true)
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
			EventOnly: mode == "event", CompareFull: mode == "replay", Timing: &row.QueryTiming,
		})
		if err != nil {
			return err
		}
		if (mode == "replay" && (!result.ComparedFullReplay || row.Path != "block")) ||
			(mode != "replay" && row.Path != mode) {
			return fmt.Errorf("unexpected path for %s: %s", task, row.Path)
		}
		page, err := result.FirstPage()
		if err != nil {
			return err
		}
		if page.Decision != "violated" || len(page.Evidence) != 50 || !page.MoreEvidence || page.RootTaskID != task ||
			page.TransactionCount != 32 || page.GrossMinor == nil || *page.GrossMinor != 3200 || result.SelectedFacts != 100 {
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
	if mode == "replay" {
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
	var ready, done sync.WaitGroup
	ready.Add(workers)
	gate := make(chan struct{})
	errs := make([]error, workers)
	for worker := range workers {
		done.Go(func() {
			ready.Done()
			<-gate
			for i := range perWorker {
				slot := worker*perWorker + i
				if err := read(&rows[slot], (17+slot*7919)%10000); err != nil {
					errs[worker] = err
					return
				}
			}
		})
	}
	ready.Wait()
	start = time.Now()
	close(gate)
	done.Wait()
	results.Wall = time.Since(start)
	runtime.ReadMemStats(&after)
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	results.BytesPerQuery = (after.TotalAlloc - before.TotalAlloc) / uint64(len(rows))
	results.collect(rows)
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
