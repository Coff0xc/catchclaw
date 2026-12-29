package stream

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

type Snapshot struct {
	Generation         uint64                      `json:"generation"`
	Decision           string                      `json:"decision"`
	Gaps               []SourceSignal              `json:"coverage_gaps"`
	Report             verification.BehaviorReport `json:"report"`
	SelectedFacts      int                         `json:"selected_observations"`
	ComparedFullReplay bool                        `json:"compared_full_replay"`
}

// Query materializes the connected observations at the two cutoffs. Compare
// checks the result against all visible observations in the same read snapshot.
func (s *Store) Query(ctx context.Context, task string, at, knownAt time.Time, compare bool) (Snapshot, error) {
	return s.QueryWithOptions(ctx, task, at, knownAt, QueryOptions{CompareFull: compare})
}

type QueryOptions struct {
	CompareFull bool
	EventOnly   bool
	// ReadSegments scans the bounded task directory and verifies each
	// requested segment on first use. Every individual block is still hashed.
	ReadSegments bool
	// PreferDenseSourceReads opts into original-key traversal for dense
	// medium-sized source prefixes without physically rebuilding the store.
	PreferDenseSourceReads bool
	// Optional per-call statistics, owned by the caller.
	Timing *QueryTiming
}

type QueryTiming struct {
	Path          string        `json:"path"`
	Sources       time.Duration `json:"sources_ns"`
	Relationships time.Duration `json:"relationships_ns"`
	Evaluation    time.Duration `json:"evaluation_ns"`
	// ReadTransaction measures View entry through release of the original
	// snapshot, including lock wait. Report evaluation uses owned values
	// after that snapshot has been released.
	ReadTransaction time.Duration `json:"read_transaction_ns,omitempty"`
	// Both are subsets of Relationships for ReadSegments queries. They
	// include waiting behind concurrent readers of this same store.
	SegmentDirectory time.Duration `json:"segment_directory_ns,omitempty"`
	SegmentPayload   time.Duration `json:"segment_payload_ns,omitempty"`
	// Disjoint subsets of Sources. ReplayObservations is counted only
	// for an explicit full comparison, before the evaluator filters rows.
	SourceWait time.Duration `json:"source_wait_ns,omitempty"`
	SourceRead time.Duration `json:"source_read_ns,omitempty"`
	// Lookup order and logical accesses for a bounded source-directory
	// miss. Cache hits and the original fallback reader leave them empty.
	SourceHeaderOrder string `json:"source_header_order,omitempty"`
	SourceHeaderSeeks int    `json:"source_header_seeks,omitempty"`
	SourceHeaderNext  int    `json:"source_header_next,omitempty"`
	// Disjoint subsets of SourceRead for a bounded original-directory miss.
	// HeaderDecode includes validation and may include mapped-value page faults.
	// Marker lookup, sorting and allocation remain in the enclosing interval.
	SourceClockPrefix  time.Duration `json:"source_clock_prefix_ns,omitempty"`
	SourceHeaderLookup time.Duration `json:"source_header_lookup_ns,omitempty"`
	SourceHeaderDecode time.Duration `json:"source_header_decode_ns,omitempty"`
	Coverage           time.Duration `json:"coverage_ns,omitempty"`
	Configuration      time.Duration `json:"configuration_ns,omitempty"`
	ReplayObservations int           `json:"replay_observations,omitempty"`
	// Disjoint subsets of Relationships. TaskDirectory and TaskPayload
	// measure ordinary packed reads only. Selection includes any tail work,
	// graph extension and fallback to the original event index.
	TaskDirectory time.Duration `json:"task_directory_ns,omitempty"`
	// TaskDelta and TaskLookup partition the ordinary TaskDirectory interval.
	TaskDelta         time.Duration `json:"task_delta_ns,omitempty"`
	TaskLookup        time.Duration `json:"task_lookup_ns,omitempty"`
	TaskCompactState  string        `json:"task_compact_state,omitempty"`
	TaskBasePackState string        `json:"task_base_pack_state,omitempty"`
	TaskPayload       time.Duration `json:"task_payload_ns,omitempty"`
	Selection         time.Duration `json:"selection_ns,omitempty"`
	// TaskInflate, TaskRows and TaskExtend cover completed steps of Selection.
	// A failed block may fall back to the event reader; residual time stays in Selection.
	TaskInflate time.Duration `json:"task_inflate_ns,omitempty"`
	TaskRows    time.Duration `json:"task_rows_ns,omitempty"`
	TaskExtend  time.Duration `json:"task_extend_ns,omitempty"`
	TailState   string        `json:"tail_state,omitempty"`
	TailWait    time.Duration `json:"tail_wait_ns,omitempty"`
	TailRead    time.Duration `json:"tail_read_ns,omitempty"`
	TailCheck   time.Duration `json:"tail_check_ns,omitempty"`
	// Ordinary tail queries independently read and validate each time.
	TailPackState string        `json:"tail_pack_state,omitempty"`
	TailScan      time.Duration `json:"tail_scan_ns,omitempty"`
	TailBoundary  time.Duration `json:"tail_boundary_ns,omitempty"`
	// Page construction runs after QueryWithOptions. ReportDigest is
	// included in FirstPage and measures the full canonical report hash.
	FirstPage    time.Duration `json:"first_page_ns,omitempty"`
	ReportDigest time.Duration `json:"report_digest_ns,omitempty"`
	DigestPath   string        `json:"digest_path,omitempty"`
	// JSON is recorded by the caller around encoding the finished page.
	JSON time.Duration `json:"json_ns,omitempty"`
}

func (t *QueryTiming) start() time.Time {
	if t == nil {
		return time.Time{}
	}
	return time.Now()
}

// QueryWithOptions can explicitly bypass the packed task read model. The old
// event index and full replay remain usable on every prepared database.
func (s *Store) QueryWithOptions(ctx context.Context, task string, at, knownAt time.Time, options QueryOptions) (Snapshot, error) {
	return s.queryWithOptions(ctx, task, at, knownAt, options, false)
}

// PageWithReuse opts into verified incremental row reuse and the fixed-schema
// canonical report view. It never builds or consults a stored checkpoint.
// Ordinary queries and Snapshot.FirstPage retain the original implementation.
func (s *Store) PageWithReuse(ctx context.Context, task string, at, knownAt time.Time, options QueryOptions) (Page, error) {
	if options.EventOnly {
		return Page{}, fmt.Errorf("incremental reuse requires a packed query")
	}
	snapshot, err := s.queryWithOptions(ctx, task, at, knownAt, options, true)
	if err != nil {
		return Page{}, err
	}
	return snapshot.firstPage(options.Timing, true)
}

func (s *Store) queryWithOptions(ctx context.Context, task string, at, knownAt time.Time, options QueryOptions, reuse bool) (Snapshot, error) {
	if knownAt.IsZero() {
		knownAt = at
	}
	timing := options.Timing
	if timing != nil {
		*timing = QueryTiming{}
	}
	var input queryInputs
	start := timing.start()
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		input, err = s.readQueryInputs(ctx, tx, task, at, knownAt, options, reuse)
		return err
	})
	if timing != nil {
		timing.ReadTransaction = time.Since(start)
	}
	if err != nil {
		return Snapshot{}, err
	}
	return s.evaluateQueryInputs(ctx, task, at, knownAt, input, options)
}

// All fields own their data or refer to an immutable, decoded source window.
// No bucket, cursor or mapped value can survive the read transaction.
type queryInputs struct {
	generation uint64
	gaps       []SourceSignal
	selected   []ingest.Batch
	full       []ingest.Batch
	count      int
}

func (s *Store) readQueryInputs(ctx context.Context, tx *bolt.Tx, task string, at, knownAt time.Time, options QueryOptions, reuse bool) (queryInputs, error) {
	timing := options.Timing
	start := timing.start()
	generation := tx.Bucket(metaBucket).Sequence()
	visible, err := s.visibleRuns(ctx, tx, generation, knownAt, &options)
	if err != nil {
		return queryInputs{}, err
	}
	selected, positions := slices.Clone(visible.batches), visible.positions
	coverageStart := timing.start()
	gaps, err := s.activeGaps(ctx, tx, at, knownAt)
	if err != nil {
		return queryInputs{}, err
	}
	if timing != nil {
		timing.Coverage = time.Since(coverageStart)
	}
	var full []ingest.Batch
	if options.CompareFull {
		full = slices.Clone(selected)
		if err := loadReplay(ctx, tx, full, positions, true); err != nil {
			return queryInputs{}, err
		}
		if timing != nil {
			for i := range full {
				timing.ReplayObservations += len(full[i].Observations)
			}
		}
	}
	configStart := timing.start()
	if err := loadReplay(ctx, tx, selected, positions, false); err != nil {
		return queryInputs{}, err
	}
	selectStart := timing.start()
	if timing != nil {
		timing.Configuration = selectStart.Sub(configStart)
	}
	var count int
	var matched bool
	var candidate taskCandidate
	var key relationKey
	path := "event"
	if !options.EventOnly {
		key = relation('t', task)
		candidate = s.timedTaskBlock(ctx, tx, key, options.ReadSegments, timing)
		candidate.reuse = reuse
	}
	selectionStart := timing.start()
	if len(candidate.raw) > 0 {
		count, matched = candidate.selectBlock(ctx, tx, key, at, visible, selected, timing)
		if matched {
			path = candidate.method
		}
	}
	if err := ctx.Err(); err != nil {
		return queryInputs{}, err
	}
	if !matched {
		count, err = loadTask(ctx, tx, selected, positions, task, at)
		if err != nil {
			return queryInputs{}, err
		}
	}
	if timing != nil {
		end := time.Now()
		timing.Path, timing.Sources = path, selectStart.Sub(start)
		timing.Relationships = end.Sub(selectStart)
		timing.Selection = end.Sub(selectionStart)
		timing.SegmentDirectory, timing.SegmentPayload = candidate.directory, candidate.payload
	}
	return queryInputs{generation, gaps, selected, full, count}, nil
}

func (s *Store) evaluateQueryInputs(ctx context.Context, task string, at, knownAt time.Time, input queryInputs, options QueryOptions) (Snapshot, error) {
	q := inventory.Query{TenantID: s.policy.TenantID, Region: s.policy.Region, Scope: s.scope, At: at}
	timing := options.Timing
	start := timing.start()
	report, err := verification.AnalyzeBehavior(ctx, q, knownAt, task, s.policy, input.selected)
	if err != nil {
		return Snapshot{}, err
	}
	if timing != nil {
		timing.Evaluation = time.Since(start)
	}
	if options.CompareFull {
		want, err := verification.AnalyzeBehavior(ctx, q, knownAt, task, s.policy, input.full)
		if err != nil {
			return Snapshot{}, err
		}
		a, err := json.Marshal(report)
		if err != nil {
			return Snapshot{}, err
		}
		b, err := json.Marshal(want)
		if err != nil {
			return Snapshot{}, err
		}
		if !bytes.Equal(a, b) {
			return Snapshot{}, fmt.Errorf("incremental refund report differs from full replay")
		}
	}
	decision := report.Decision
	if len(input.gaps) != 0 && decision == "satisfied" {
		decision = "unknown"
	}
	// The evaluator points coverage times at source headers. A caller may
	// edit its own report, so never expose pointers into a shared directory.
	for i := range report.Coverage {
		c := &report.Coverage[i]
		if c.WindowStart != nil {
			start := *c.WindowStart
			c.WindowStart = &start
		}
		if c.LastComplete != nil {
			end := *c.LastComplete
			c.LastComplete = &end
		}
	}
	return Snapshot{input.generation, decision, input.gaps, report, input.count, options.CompareFull}, nil
}

type runSnapshot struct {
	transaction int
	generation  uint64
	cutoff      [12]byte
	nextClock   [12]byte // first excluded time; zero means the clock cursor ended
	batches     []ingest.Batch
	positions   map[runKey]int
	tailMu      sync.Mutex
	tail        *tailSnapshot
}

// Maintenance can commit a different transaction without adding evidence.
// Only an exact cutoff may reuse a tail. The directory can cover a wider
// interval within the same transaction and evidence generation.
func (s *Store) visibleRuns(ctx context.Context, tx *bolt.Tx, generation uint64, knownAt time.Time, options *QueryOptions) (*runSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var timing *QueryTiming
	var preferDense bool
	if options != nil {
		timing, preferDense = options.Timing, options.PreferDenseSourceReads
	}
	cutoff := sortableTime(knownAt)
	current := func(cached *runSnapshot) bool {
		return cached != nil && cached.transaction == tx.ID() && cached.generation == generation && cached.cutoff == cutoff
	}
	if cached := s.visible.Load(); current(cached) {
		return cached, nil
	}
	// Coalesce concurrent misses after a write. A reader with an older
	// transaction cannot reuse a snapshot from another generation.
	wait := timing.start()
	s.visibleMu.Lock()
	defer s.visibleMu.Unlock()
	if timing != nil {
		timing.SourceWait = time.Since(wait)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cached := s.visible.Load()
	if current(cached) {
		return cached, nil
	}
	if cached != nil && cached.transaction == tx.ID() && cached.generation == generation && cached.coversClock(cutoff) {
		// Don't copy a mutex or carry a tail across knowledge cutoffs.
		visible := &runSnapshot{transaction: tx.ID(), generation: generation, cutoff: cutoff,
			nextClock: cached.nextClock, batches: cached.batches, positions: cached.positions}
		s.visible.Store(visible)
		return visible, nil
	}
	start := timing.start()
	visible, err := s.readDynamicRuns(ctx, tx, generation, cutoff, timing, preferDense)
	if timing != nil {
		timing.SourceRead = time.Since(start)
	}
	if err != nil {
		return nil, err
	}
	// A reader can begin before a write and reach this mutex after a newer
	// reader. Return its checked snapshot without replacing a newer one.
	if cached == nil || cached.transaction <= visible.transaction {
		s.visible.Store(visible)
	}
	return visible, nil
}

// Check the same source identities on checkpoint, dynamic and replay paths.
// Compare each visible clock key directly with the stored header so a stale
// or duplicate key cannot hide behind a second, correctly dated entry.
func (s *Store) readVisibleRuns(ctx context.Context, tx *bolt.Tx, generation uint64, cutoff [12]byte) (*runSnapshot, error) {
	visible := &runSnapshot{transaction: tx.ID(), generation: generation, cutoff: cutoff, positions: make(map[runKey]int)}
	runs, times := tx.Bucket(runsBucket), tx.Bucket(timeBucket)
	if runs == nil || times == nil {
		return nil, fmt.Errorf("missing refund sources or clock")
	}
	formats := s.runFormats()
	clock := times.Cursor()
	for key, _ := clock.First(); key != nil; key, _ = clock.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(key) != len(cutoff)+len(runKey{}) {
			return nil, fmt.Errorf("malformed stream clock entry")
		}
		if bytes.Compare(key[:len(cutoff)], cutoff[:]) > 0 {
			copy(visible.nextClock[:], key[:len(cutoff)])
			break
		}
		if err := s.appendHeader(visible, formats, key, runs.Get(key[len(cutoff):])); err != nil {
			return nil, err
		}
	}
	return visible, nil
}

func (s *Store) runFormats() map[string]string {
	formats := make(map[string]string)
	for _, src := range s.policy.Sources {
		if src.Scope == s.scope && supported(src.Schema) {
			formats[src.ID] = src.Schema
		}
	}
	return formats
}

func (s *Store) appendHeader(visible *runSnapshot, formats map[string]string, key, raw []byte) error {
	id := runKey(key[len(visible.cutoff):])
	var run ingest.SourceRun
	if err := json.Unmarshal(raw, &run); err != nil {
		return err
	}
	if run.Schema != ingest.SourceRunSchema || run.Scope != s.scope || run.TenantID != s.policy.TenantID ||
		run.Region != s.policy.Region || run.Purpose != s.policy.Purpose || run.DataClass != s.policy.DataClass ||
		run.Format == "" || formats[run.SourceID] != run.Format {
		return fmt.Errorf("refund source outside authorized contract")
	}
	when := sortableTime(availableAt(run))
	if run.RunID != evidence.HashPrefix+hex.EncodeToString(id[:]) || !bytes.Equal(key[:len(visible.cutoff)], when[:]) {
		return fmt.Errorf("invalid refund source clock or identity")
	}
	visible.positions[id] = len(visible.batches)
	visible.batches = append(visible.batches, ingest.Batch{Run: run})
	return nil
}

func loadReplay(ctx context.Context, tx *bolt.Tx, batches []ingest.Batch, positions map[runKey]int, all bool) error {
	cur := tx.Bucket(factBucket).Cursor()
	for run, pos := range positions {
		if !all && behaviorFormat(batches[pos].Run.Format) {
			continue
		}
		for key, raw := cur.Seek(run[:]); bytes.HasPrefix(key, run[:]); key, raw = cur.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			var fact ingest.Observation
			if err := json.Unmarshal(raw, &fact); err != nil {
				return err
			}
			batches[pos].Observations = append(batches[pos].Observations, fact)
		}
	}
	return nil
}

func loadTask(ctx context.Context, tx *bolt.Tx, batches []ingest.Batch, positions map[runKey]int, task string, at time.Time) (int, error) {
	key := relation('t', task)
	walk := taskWalk{queue: []relationKey{key}, seenKeys: map[relationKey]bool{key: true}}
	return walk.read(ctx, tx, positions, at, func(pos int, fact ingest.Observation) {
		batches[pos].Observations = append(batches[pos].Observations, fact)
	})
}

// Both a complete lookup and a continuation from a verified component use
// this event index traversal. Only the continuation has an overlap budget.
type taskWalk struct {
	queue    []relationKey
	seenKeys map[relationKey]bool
	overlap  *taskOverlap
}

func (w *taskWalk) read(ctx context.Context, tx *bolt.Tx, positions map[runKey]int, at time.Time, add func(int, ingest.Observation)) (int, error) {
	seenFacts := map[factKey]bool{}
	count := 0
	facts, index := tx.Bucket(factBucket), tx.Bucket(joinBucket).Cursor()
	for i := 0; i < len(w.queue); i++ {
		prefix := w.queue[i]
		for key, _ := index.Seek(prefix[:]); bytes.HasPrefix(key, prefix[:]); key, _ = index.Next() {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			if len(key) != len(prefix)+len(factKey{}) {
				return 0, fmt.Errorf("malformed stream relationship")
			}
			var id factKey
			copy(id[:], key[len(prefix):])
			if seenFacts[id] {
				continue
			}
			if w.overlap != nil && len(seenFacts) >= maxOverlapFacts {
				return 0, errTaskOverlap
			}
			seenFacts[id] = true
			var run runKey
			copy(run[:], id[:])
			pos, visible := positions[run]
			if !visible {
				continue
			}
			raw := facts.Get(id[:])
			if w.overlap != nil {
				duplicate, err := w.overlap.visit(raw)
				if err != nil {
					return 0, err
				}
				if duplicate {
					continue
				}
			}
			var fact ingest.Observation
			if err := json.Unmarshal(raw, &fact); err != nil {
				return 0, err
			}
			if fact.ObservedAt != nil && fact.ObservedAt.After(at) {
				continue
			}
			add(pos, fact)
			count++
			more, err := relationships(fact)
			if err != nil {
				return 0, err
			}
			for _, ref := range more {
				if !w.seenKeys[ref] {
					w.seenKeys[ref] = true
					w.queue = append(w.queue, ref)
				}
			}
		}
	}
	return count, nil
}

type Page struct {
	Schema             string                          `json:"schema"`
	Generation         uint64                          `json:"generation"`
	RootTaskID         string                          `json:"root_task_id"`
	TenantID           string                          `json:"tenant_id"`
	Region             string                          `json:"region"`
	Scope              ingest.Scope                    `json:"scope"`
	At                 time.Time                       `json:"at"`
	KnownAt            time.Time                       `json:"known_at"`
	Decision           string                          `json:"decision"`
	ReasonCodes        []string                        `json:"reason_codes"`
	CoverageGaps       []SourceSignal                  `json:"coverage_gaps"`
	TransactionCount   int                             `json:"transaction_count"`
	Currency           string                          `json:"currency,omitempty"`
	GrossMinor         *int64                          `json:"gross_minor"`
	NetMinor           *int64                          `json:"net_minor"`
	ExcessMinor        *int64                          `json:"historical_excess_minor"`
	Evidence           []verification.BehaviorCitation `json:"evidence"`
	MoreEvidence       bool                            `json:"more_evidence"`
	FullReportDigest   string                          `json:"full_report_digest"`
	ComparedFullReplay bool                            `json:"compared_full_replay"`
}

// FirstPage returns at most fifty references in report order. The full report
// remains available for independent replay and evidence inspection.
func (s Snapshot) FirstPage() (Page, error) {
	return s.firstPage(nil, false)
}

// FirstPageWithTiming isolates the checked report layout from query options.
// It never reads the store, reuses a tail or changes the selected evidence.
func (s Snapshot) FirstPageWithTiming(timing *QueryTiming, checked bool) (Page, error) {
	return s.firstPage(timing, checked)
}

func (s Snapshot) firstPage(timing *QueryTiming, checked bool) (Page, error) {
	start := timing.start()
	r := s.Report
	out := Page{Schema: firstPageSchema, Generation: s.Generation, RootTaskID: r.RootTaskID,
		TenantID: r.TenantID, Region: r.Region, Scope: r.Scope,
		At: r.At, KnownAt: r.KnownAt, Decision: s.Decision, ReasonCodes: r.ReasonCodes, CoverageGaps: s.Gaps,
		TransactionCount: r.TransactionCount, Currency: r.Currency, GrossMinor: r.GrossMinor, NetMinor: r.NetMinor,
		ExcessMinor: r.ExcessMinor, Evidence: []verification.BehaviorCitation{}, ComparedFullReplay: s.ComparedFullReplay}
	for ref := range r.EvidenceCitations {
		if len(out.Evidence) == 50 {
			out.MoreEvidence = true
			break
		}
		out.Evidence = append(out.Evidence, ref)
	}
	hashing := timing.start()
	if timing != nil {
		timing.DigestPath, timing.JSON = "reference", 0
	}
	var digest string
	var err error
	if checked {
		digest, err = reportDigest(r, timing)
	} else {
		digest, err = evidence.HashValue(r)
	}
	out.FullReportDigest = digest
	if timing != nil {
		timing.ReportDigest = time.Since(hashing)
		timing.FirstPage = time.Since(start)
	}
	return out, err
}
