package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

const (
	maxRefundBatchTasks  = 500
	maxRefundTaskFile    = 128 << 10
	maxRefundBatchOutput = 16 << 20
	maxRefundBatchPage   = 256 << 10
	maxRefundReplayDB    = 64 << 20
)

// Recognize explicit batch flags, even empty values. Never interpret a failed
// batch request as a single task, an ingestion or a maintenance operation.
func selectRefundBatch(set *flag.FlagSet) (bool, error) {
	var batch bool
	var incompatible string
	set.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "tasks", "workers", "prepare-dynamic":
			batch = true
		case "policy", "db", "region", "environment", "connector", "at", "known-at",
			"reuse-tail", "checked-digest", "event-index", "read-segments", "read-dense-sources", "compare-full":
		case "preload-task-index-mib":
			if f.Value.String() == "0" {
				incompatible = f.Name
			}
		default:
			incompatible = f.Name
		}
	})
	if batch && incompatible != "" {
		return false, fmt.Errorf("invalid --%s for a read-only first-page batch", incompatible)
	}
	if batch && set.NArg() != 0 {
		return false, fmt.Errorf("--tasks accepts no positional arguments")
	}
	return batch, nil
}

type refundBatchPlan struct {
	path, policyPath, region string
	scope                    ingest.Scope
	workers                  int
	reuse, checked, prepare  bool
	preloadMiB               int64
	options                  stream.QueryOptions

	ids          []string
	at, known    time.Time
	policy       ingest.Policy
	policyDigest [sha256.Size]byte
}

func (p *refundBatchPlan) bind(tasks, at, known string) error {
	for _, path := range []string{tasks, p.policyPath, p.path} {
		if path == "" || path == "-" || strings.HasPrefix(strings.ReplaceAll(path, "\\", "/"), "//") || strings.Contains(path, "://") {
			return fmt.Errorf("--tasks requires local task, policy and database files")
		}
	}
	if p.region == "" || p.scope.Environment == "" || p.scope.Connector == "" || at == "" {
		return fmt.Errorf("--tasks requires --region, --environment, --connector and --at")
	}
	if p.workers < 1 || p.workers > 20 {
		return fmt.Errorf("--workers must be between 1 and 20")
	}
	if p.preloadMiB < 0 || p.preloadMiB > 128 {
		return fmt.Errorf("batch preload must be between 1 and 128 MiB when requested")
	}
	if p.prepare && !p.reuse {
		return fmt.Errorf("--prepare-dynamic requires --reuse-tail")
	}
	if p.prepare && p.options.PreferDenseSourceReads {
		return fmt.Errorf("--read-dense-sources cannot be combined with --prepare-dynamic")
	}
	if p.reuse && p.checked || p.options.EventOnly && (p.reuse || p.options.ReadSegments || p.preloadMiB > 0) ||
		p.options.ReadSegments && p.preloadMiB > 0 {
		return fmt.Errorf("incompatible batch reader options")
	}
	if known == "" {
		known = at
	}
	var err error
	if p.at, err = optionalCutoff(at); err != nil || p.at.IsZero() {
		return fmt.Errorf("batch --at requires a nonzero RFC3339 time")
	}
	if p.known, err = optionalCutoff(known); err != nil || p.known.IsZero() {
		return fmt.Errorf("batch --known-at requires a nonzero RFC3339 time")
	}
	if p.known.Before(p.at) {
		return fmt.Errorf("batch --known-at cannot precede --at")
	}
	if p.ids, err = readRefundTaskIDs(tasks); err != nil {
		return err
	}
	if p.options.CompareFull && (p.workers != 1 || len(p.ids) > 4) {
		return fmt.Errorf("batch --compare-full requires one worker and at most four tasks")
	}
	p.policy, p.policyDigest, err = p.authority()
	return err
}

func readRefundTaskIDs(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxRefundTaskFile {
		return nil, fmt.Errorf("--tasks requires a regular file of at most 128 KiB")
	}
	raw, err := readRiskFile(path)
	if err != nil {
		return nil, err
	}
	var ids []string
	if len(raw) > maxRefundTaskFile || json.Unmarshal(raw, &ids) != nil || len(ids) == 0 || len(ids) > maxRefundBatchTasks {
		return nil, fmt.Errorf("--tasks expects one JSON array of 1–500 task IDs")
	}
	for i, id := range ids {
		if !ingest.EvidenceReference(id) || strings.ContainsAny(id[:1], "-_.") || strings.Contains(id, ":") || strings.Contains(id, "..") {
			return nil, fmt.Errorf("invalid task ID at position %d", i+1)
		}
	}
	return ids, nil
}

// Require both the current grants and the exact bytes the operator supplied.
// No policy, scope or path is accepted from a task entry.
func (p *refundBatchPlan) authority() (ingest.Policy, [sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	raw, err := readRiskFile(p.policyPath)
	if err != nil {
		return ingest.Policy{}, digest, err
	}
	policy, err := ingest.ParsePolicy(raw)
	if err != nil {
		return ingest.Policy{}, digest, err
	}
	found := false
	for _, source := range policy.Sources {
		if source.Scope == p.scope {
			if _, err := policy.Authorize(source.ID, p.region); err != nil {
				return ingest.Policy{}, digest, err
			}
			found = true
		}
	}
	if !found {
		return ingest.Policy{}, digest, fmt.Errorf("refund batch has no registered source for this scope")
	}
	return policy, sha256.Sum256(raw), nil
}

func (p *refundBatchPlan) run(ctx context.Context, out io.Writer) error {
	data, err := p.collect(ctx)
	if err != nil {
		return err
	}
	return p.publish(ctx, out, data)
}

func (p *refundBatchPlan) collect(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	before, err := os.Stat(p.path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("batch database must be a regular file")
	}
	if p.options.CompareFull && before.Size() > maxRefundReplayDB {
		return nil, fmt.Errorf("batch --compare-full requires a database of at most 64 MiB")
	}
	// bbolt holds one shared read-only file lock for the entire batch.
	// Release it before rereading the operator policy or writing to a pipe.
	store, err := stream.Open(p.path, p.policy, p.scope, true)
	if err != nil {
		return nil, err
	}
	data, readErr := p.execute(ctx, store)
	closeErr := store.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if after, err := os.Stat(p.path); err != nil || !os.SameFile(before, after) ||
		before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, fmt.Errorf("refund database changed during batch")
	}
	return data, nil
}

func (p *refundBatchPlan) publish(ctx context.Context, out io.Writer, data []byte) error {
	_, digest, err := p.authority()
	if err != nil {
		return fmt.Errorf("recheck batch authority: %w", err)
	}
	if digest != p.policyDigest {
		return fmt.Errorf("refund policy changed during batch")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	n, err := out.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func (p *refundBatchPlan) execute(ctx context.Context, store *stream.Store) ([]byte, error) {
	if p.preloadMiB > 0 {
		if _, err := store.PreloadTaskIndex(ctx, p.preloadMiB<<20); err != nil {
			return nil, fmt.Errorf("batch preload: %w", err)
		}
	}
	var generation uint64
	var pin sync.Once
	if p.prepare {
		prepared, err := store.PrepareDynamic(ctx, p.at, p.known)
		if err != nil {
			return nil, fmt.Errorf("batch preparation: %w", err)
		}
		if !prepared.Ready {
			return nil, fmt.Errorf("dynamic preparation unavailable at generation %d", prepared.Generation)
		}
		pin.Do(func() { generation = prepared.Generation })
	}
	return orderedRefundPages(ctx, p.ids, p.workers, func(ctx context.Context, id string) (stream.Page, error) {
		page, err := p.page(ctx, store, id)
		if err != nil {
			return stream.Page{}, err
		}
		pin.Do(func() { generation = page.Generation })
		if page.Generation != generation || page.RootTaskID != id || page.Scope != p.scope ||
			page.TenantID != p.policy.TenantID || page.Region != p.region || !page.At.Equal(p.at) ||
			!page.KnownAt.Equal(p.known) || page.ComparedFullReplay != p.options.CompareFull {
			return stream.Page{}, fmt.Errorf("inconsistent refund batch snapshot")
		}
		return page, nil
	})
}

func (p *refundBatchPlan) page(ctx context.Context, store *stream.Store, id string) (stream.Page, error) {
	if p.reuse {
		return store.PageWithReuse(ctx, id, p.at, p.known, p.options)
	}
	snapshot, err := store.QueryWithOptions(ctx, id, p.at, p.known, p.options)
	if err != nil {
		return stream.Page{}, err
	}
	if p.checked {
		return snapshot.FirstPageWithTiming(nil, true)
	}
	return snapshot.FirstPage()
}

// Reject oversize user-controlled references before JSON escaping can expand
// them. This cheap lower bound is followed by the exact wire-size check.
func refundPageMinimumBytes(page stream.Page) int {
	n := len(page.RootTaskID) + len(page.TenantID) + len(page.Region) + len(page.Scope.Environment) +
		len(page.Scope.Connector) + len(page.Currency) + len(page.Decision)
	for _, code := range page.ReasonCodes {
		n += len(code) + 2
	}
	for _, gap := range page.CoverageGaps {
		n += len(gap.SourceID) + len(gap.EvidenceRef) + len(gap.State) + len(`{"source_id":"","evidence_ref":""}`)
	}
	for _, ref := range page.Evidence {
		n += len(ref.ObservationRef) + len(ref.SourceRunRef) + len(ref.Revision)
	}
	return n
}

// Only the bounded first-page encodings survive each read. Workers own disjoint
// slots, cancel their peers on failure and never publish individual results.
func orderedRefundPages(ctx context.Context, ids []string, workers int, read func(context.Context, string) (stream.Page, error)) ([]byte, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	pages := make([][]byte, len(ids))
	var size atomic.Int64
	size.Store(int64(len(ids) + 2)) // brackets, commas and final newline
	var wg sync.WaitGroup
	for worker := range min(workers, len(ids)) {
		wg.Go(func() {
			for i := worker; i < len(ids) && ctx.Err() == nil; i += workers {
				page, err := read(ctx, ids[i])
				if err != nil {
					cancel(fmt.Errorf("task %d: %w", i+1, err))
					return
				}
				if refundPageMinimumBytes(page) > maxRefundBatchPage {
					cancel(fmt.Errorf("task %d exceeds 256 KiB per page", i+1))
					return
				}
				raw, err := json.Marshal(page)
				if err != nil {
					cancel(fmt.Errorf("encode task %d: %w", i+1, err))
					return
				}
				if len(raw) > maxRefundBatchPage || size.Add(int64(len(raw))) > maxRefundBatchOutput {
					cancel(fmt.Errorf("batch output exceeds 256 KiB per page or 16 MiB total"))
					return
				}
				pages[i] = raw
			}
		})
	}
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	data := make([]byte, 0, size.Load())
	data = append(data, '[')
	for i, page := range pages {
		if i > 0 {
			data = append(data, ',')
		}
		data = append(data, page...)
	}
	return append(data, ']', '\n'), nil
}
