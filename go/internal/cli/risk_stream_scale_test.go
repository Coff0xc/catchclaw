package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	bolt "go.etcd.io/bbolt"
)

// TestMeasureRefundStreamScale is an opt-in local performance acceptance run.
func TestMeasureRefundStreamScale(t *testing.T) {
	dir := os.Getenv("CATCHCLAW_REFUND_SCALE_DIR")
	if dir == "" {
		t.Skip("set CATCHCLAW_REFUND_SCALE_DIR to a new local directory")
	}
	roots := 10000
	if raw := os.Getenv("CATCHCLAW_REFUND_SCALE_TASKS"); raw != "" {
		var err error
		roots, err = strconv.Atoi(raw)
		if err != nil || roots < 20 || roots > 10000 {
			t.Fatal("CATCHCLAW_REFUND_SCALE_TASKS must be in [20,10000]")
		}
	}
	_, policy := readRefundPolicy(t)
	path := filepath.Join(dir, "refund.db")
	resume := os.Getenv("CATCHCLAW_REFUND_SCALE_RESUME") == "1"
	if resume {
		prior, err := stream.Open(path, policy, refundScope, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := prior.Close(); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	setupStart := time.Now()
	store, err := stream.Open(path, policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	var pending []stream.Export
	var expected []int
	replayed := 0
	queue := func(source string, raw []byte, count int) {
		// Per-export hashes make the ordered corpus fingerprint independent of
		// JSON concatenation boundaries and the local ingestion clock.
		sum := sha256.Sum256(raw)
		_, _ = digest.Write(sum[:])
		pending = append(pending, stream.Export{Source: source, Data: raw})
		expected = append(expected, count)
	}
	flush := func() int {
		t.Helper()
		commits, err := store.AppendBatch(pending, historyTime("10:20:00"))
		if err != nil || len(commits) != len(pending) {
			t.Fatalf("append export group: %v", err)
		}
		count := 0
		for i, commit := range commits {
			switch {
			case commit.Replayed:
				replayed += expected[i]
				count += expected[i]
			case expected[i] == 0 || commit.Observations == expected[i]:
				count += commit.Observations
			default:
				t.Fatalf("wrong source event count: %+v, expected %d", commit, expected[i])
			}
		}
		pending, expected = nil, nil
		return count
	}
	for _, source := range []string{"directory", "approved-tasks", "effective-permissions"} {
		queue(source, refundFixture(t, source), 3)
	}
	config := flush()
	business := 0
	for start := 0; start < roots; start += 100 {
		packets := scaleFacts(start, min(start+100, roots))
		for i, source := range []string{"task-instances", "business-approvals", "tool-runtime", "business-ledger"} {
			queue(source, refundExport(t, policy, source, fmt.Sprintf("scale-%05d", start), historyTime("10:10:00"), packets[i]), len(packets[i]))
		}
		if start == 0 || len(pending) == 20 || start+100 >= roots {
			business += flush()
			t.Logf("committed %d business observations (%d total replayed)", business, replayed)
		}
		if start == 0 && !resume {
			check, err := store.Query(context.Background(), scaleTask(0), historyTime("10:10:00"), time.Time{}, true)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("first batch compared with full replay: %s, %d transactions", check.Decision, check.Report.TransactionCount)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	setup := time.Since(setupStart)
	if business != roots*100 {
		t.Fatalf("unexpected committed event count %d", business)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("os=%s arch=%s go=%s gomaxprocs=%d roots=%d config_observations=%d business_observations=%d replayed_observations=%d corpus_sha256=%s database_bytes=%d setup_ms=%.3f",
		runtime.GOOS, runtime.GOARCH, runtime.Version(), runtime.GOMAXPROCS(0), roots, config, business, replayed,
		hex.EncodeToString(digest.Sum(nil)), info.Size(), ms(setup))
	measureRefundStreamReads(t, path, filepath.Join(dir, "latency-ns.json"), policy, roots)
}

// TestRemeasureRefundStreamReads reuses the original million-event database
// without writing to it or regenerating any source exports.
func TestRemeasureRefundStreamReads(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_SCALE_DB")
	if path == "" {
		t.Skip("set CATCHCLAW_REFUND_SCALE_DB to the populated million-event database")
	}
	samples := os.Getenv("CATCHCLAW_REFUND_SCALE_SAMPLES")
	if samples == "" || filepath.Ext(samples) != ".json" {
		t.Fatal("set CATCHCLAW_REFUND_SCALE_SAMPLES to a new JSON sample file")
	}
	if _, err := os.Lstat(samples); !os.IsNotExist(err) {
		t.Fatalf("sample file must not exist: %s (%v)", samples, err)
	}
	_, policy := readRefundPolicy(t)
	measureRefundStreamReads(t, path, samples, policy, 10000)
}

func measureRefundStreamReads(t *testing.T, path, samplePath string, policy ingest.Policy, roots int) {
	t.Helper()
	reopenStart := time.Now()
	reader, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	at := historyTime("10:10:00")
	query := func(task string) error {
		result, err := reader.Query(context.Background(), task, at, at, false)
		if err != nil {
			return err
		}
		page, err := result.FirstPage()
		if err != nil {
			return err
		}
		if len(page.Evidence) != 50 || !page.MoreEvidence || page.RootTaskID != task ||
			page.TransactionCount != 32 || page.GrossMinor == nil || *page.GrossMinor != 3200 || result.SelectedFacts != 100 {
			return fmt.Errorf("wrong first page for %s: decision=%s transactions=%d selected=%d refs=%d", task,
				page.Decision, page.TransactionCount, result.SelectedFacts, len(page.Evidence))
		}
		_, err = json.Marshal(page)
		return err
	}
	if err := query(scaleTask(0)); err != nil {
		t.Fatal(err)
	}
	first := time.Since(reopenStart)
	t.Logf("reopen_first_ms=%.3f", ms(first))
	const workers, perWorker = 20, 25
	for i := 0; i < workers; i++ {
		if err := query(scaleTask((17 + i*7919) % roots)); err != nil {
			t.Fatal(err)
		}
	}
	var memBefore, memAfter runtime.MemStats
	runtime.ReadMemStats(&memBefore)
	elapsed := make([]time.Duration, workers*perWorker)
	errs := make([]error, workers)
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	ready.Add(workers)
	done.Add(workers)
	for worker := 0; worker < workers; worker++ {
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			for i := 0; i < perWorker; i++ {
				slot := worker*perWorker + i
				task := scaleTask((17 + slot*7919) % roots)
				begin := time.Now()
				if err := query(task); err != nil {
					errs[worker] = err
					return
				}
				elapsed[slot] = time.Since(begin)
			}
		}()
	}
	ready.Wait()
	wall := time.Now()
	close(start)
	done.Wait()
	queryWall := time.Since(wall)
	runtime.ReadMemStats(&memAfter)
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	samples, err := json.Marshal(elapsed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(samplePath, append(samples, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	slices.Sort(elapsed)
	t.Logf("readers=%d samples=%d max_refs=50 query_wall_ms=%.3f median_ms=%.3f p95_ms=%.3f max_ms=%.3f mean_alloc_bytes=%d",
		workers, len(elapsed), ms(queryWall), ms(elapsed[len(elapsed)/2]), ms(elapsed[95*len(elapsed)/100-1]), ms(elapsed[len(elapsed)-1]),
		(memAfter.TotalAlloc-memBefore.TotalAlloc)/uint64(len(elapsed)))
}

func TestInspectRefundStreamCorpus(t *testing.T) {
	dir := os.Getenv("CATCHCLAW_REFUND_SCALE_INSPECT_DIR")
	if dir == "" {
		t.Skip("set CATCHCLAW_REFUND_SCALE_INSPECT_DIR to a completed benchmark directory")
	}
	db, err := bolt.Open(filepath.Join(dir, "refund.db"), 0o600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count, total, largest int64
	if err := db.View(func(tx *bolt.Tx) error {
		facts := tx.Bucket([]byte("observations"))
		if tx.Bucket([]byte("refund-stream/v1")) == nil || facts == nil {
			return fmt.Errorf("missing refund stream v1 buckets")
		}
		return facts.ForEach(func(_, value []byte) error {
			count++
			total += int64(len(value))
			largest = max(largest, int64(len(value)))
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("benchmark database has no observations")
	}
	t.Logf("normalized_records=%d serialized_observation_bytes=%d mean_observation_bytes=%.2f max_observation_bytes=%d",
		count, total, float64(total)/float64(count), largest)
}

func ms(value time.Duration) float64 { return float64(value) / float64(time.Millisecond) }

func scaleTask(index int) string { return fmt.Sprintf("scale-task-%05d", index) }

func scaleFacts(start, end int) [4][]any {
	var out [4][]any
	at, approved := historyTime("10:00:00"), historyTime("10:00:01")
	intent, attempted, booked := historyTime("10:00:20"), historyTime("10:01:00"), historyTime("10:03:00")
	for i := start; i < end; i++ {
		root := scaleTask(i)
		child, grant := root+"/child", root+"/approval"
		out[0] = append(out[0],
			map[string]any{"event_id": root, "observed_at": at, "task_id": root, "deployment_id": "support-01", "actor_ref": "agent:support"},
			map[string]any{"event_id": child, "observed_at": at, "task_id": child, "parent_task_id": root,
				"delegator_ref": "agent:support", "deployment_id": "worker-01", "actor_ref": "agent:worker-1"})
		for _, id := range []string{grant, root + "/unused-approval"} {
			out[1] = append(out[1], map[string]any{"event_id": id, "observed_at": approved, "authorization_id": id,
				"task_id": root, "decision": "approved", "reviewer_ref": "reviewer:payments", "resource": "payment:order",
				"operation": "refund", "object_ref": "order-a", "recipient_ref": "original-payment",
				"fields": []string{"refund_amount"}, "currency": "CNY", "limit_minor": 10000,
				"policy_revision": "refund-policy-1", "permission_revision": "permissions-1"})
		}
		action := ingest.Activity{TaskID: child, DeploymentID: "worker-01", ActorRef: "agent:worker-1", Operation: "refund",
			Resource: "payment:order", ObjectRef: "order-a"}
		for j := range 32 {
			operation := fmt.Sprintf("%s/op-%02d", root, j)
			call := ingest.BehaviorInvocation{Activity: action, Kind: "operation", OperationID: operation, AuthorizationID: grant,
				RecipientRef: "original-payment", PolicyRevision: "refund-policy-1", PermissionRevision: "permissions-1"}
			out[2] = append(out[2], scaleInvocation{call, operation, intent})
			call.Kind, call.AttemptID, call.ToolStatus = "attempt", operation+"/attempt", "succeeded"
			out[2] = append(out[2], scaleInvocation{call, call.AttemptID, attempted})
			out[3] = append(out[3], map[string]any{"event_id": operation + "/settled", "observed_at": booked,
				"task_id": child, "operation_id": operation, "attempt_id": call.AttemptID, "transaction_id": operation + "/txn",
				"status": "settled", "object_ref": "order-a", "recipient_ref": "original-payment",
				"currency": "CNY", "amount_minor": 100, "fields": []string{"refund_amount"}})
		}
	}
	return out
}

type scaleInvocation struct {
	ingest.BehaviorInvocation
	EventID string    `json:"event_id"`
	At      time.Time `json:"observed_at"`
}
