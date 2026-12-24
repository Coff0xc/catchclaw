package stream

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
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
	// Optional per-call statistics, owned by the caller.
	Timing *QueryTiming
}

type QueryTiming struct {
	Path          string        `json:"path"`
	Sources       time.Duration `json:"sources_ns"`
	Relationships time.Duration `json:"relationships_ns"`
	Evaluation    time.Duration `json:"evaluation_ns"`
}

// QueryWithOptions can explicitly bypass the packed task read model. The old
// event index and full replay remain usable on every prepared database.
func (s *Store) QueryWithOptions(ctx context.Context, task string, at, knownAt time.Time, options QueryOptions) (Snapshot, error) {
	compare := options.CompareFull
	if knownAt.IsZero() {
		knownAt = at
	}
	q := inventory.Query{TenantID: s.policy.TenantID, Region: s.policy.Region, Scope: s.scope, At: at}
	var result Snapshot
	err := s.db.View(func(tx *bolt.Tx) error {
		start := time.Now()
		generation := tx.Bucket(metaBucket).Sequence()
		visible, err := s.visibleRuns(ctx, tx, generation, knownAt)
		if err != nil {
			return err
		}
		selected, positions := slices.Clone(visible.batches), visible.positions
		gaps, err := activeGaps(tx, at, knownAt)
		if err != nil {
			return err
		}
		var full []ingest.Batch
		if compare {
			full = slices.Clone(selected)
			if err := loadReplay(ctx, tx, full, positions, true); err != nil {
				return err
			}
		}
		if err := loadReplay(ctx, tx, selected, positions, false); err != nil {
			return err
		}
		selectStart := time.Now()
		var count int
		var matched bool
		path := "event"
		if !options.EventOnly {
			key := relation('t', task)
			if raw, method := s.taskBlock(tx, key, generation); len(raw) > 0 {
				count, matched = selectBlock(ctx, raw, key, at, positions, selected)
				if matched {
					path = method
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !matched {
			count, err = loadTask(ctx, tx, selected, positions, task, at)
			if err != nil {
				return err
			}
		}
		ruleStart := time.Now()
		report, err := verification.AnalyzeBehavior(ctx, q, knownAt, task, s.policy, selected)
		if err != nil {
			return err
		}
		if options.Timing != nil {
			*options.Timing = QueryTiming{Path: path, Sources: selectStart.Sub(start),
				Relationships: ruleStart.Sub(selectStart), Evaluation: time.Since(ruleStart)}
		}
		if compare {
			want, err := verification.AnalyzeBehavior(ctx, q, knownAt, task, s.policy, full)
			if err != nil {
				return err
			}
			a, err := json.Marshal(report)
			if err != nil {
				return err
			}
			b, err := json.Marshal(want)
			if err != nil {
				return err
			}
			if !bytes.Equal(a, b) {
				return fmt.Errorf("incremental refund report differs from full replay")
			}
		}
		decision := report.Decision
		if len(gaps) != 0 && decision == "satisfied" {
			decision = "unknown"
		}
		result = Snapshot{generation, decision, gaps, report, count, compare}
		return nil
	})
	if err != nil {
		return Snapshot{}, err
	}
	return result, nil
}

type runSnapshot struct {
	generation uint64
	cutoff     [12]byte
	batches    []ingest.Batch
	positions  map[runKey]int
}

// The cache contains one immutable run directory, keyed by the exact read
// transaction generation and knowledge cutoff. Observations and coverage
// signals are still read from the transaction for each query.
func (s *Store) visibleRuns(ctx context.Context, tx *bolt.Tx, generation uint64, knownAt time.Time) (*runSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cutoff := sortableTime(knownAt)
	if cached := s.visible.Load(); cached != nil && cached.generation == generation && cached.cutoff == cutoff {
		return cached, nil
	}
	visible := &runSnapshot{generation: generation, cutoff: cutoff, positions: make(map[runKey]int)}
	runs, clock := tx.Bucket(runsBucket), tx.Bucket(timeBucket).Cursor()
	for key, _ := clock.First(); key != nil; key, _ = clock.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(key) != len(cutoff)+len(runKey{}) {
			return nil, fmt.Errorf("malformed stream clock entry")
		}
		if bytes.Compare(key[:len(cutoff)], cutoff[:]) > 0 {
			break
		}
		var id runKey
		copy(id[:], key[len(cutoff):])
		var run ingest.SourceRun
		if err := json.Unmarshal(runs.Get(id[:]), &run); err != nil {
			return nil, err
		}
		visible.positions[id] = len(visible.batches)
		visible.batches = append(visible.batches, ingest.Batch{Run: run})
	}
	s.visible.Store(visible)
	return visible, nil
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
	queue := []relationKey{relation('t', task)}
	seenKeys := map[relationKey]bool{queue[0]: true}
	seenFacts := map[factKey]bool{}
	count := 0
	facts, index := tx.Bucket(factBucket), tx.Bucket(joinBucket).Cursor()
	for i := 0; i < len(queue); i++ {
		prefix := queue[i]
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
			seenFacts[id] = true
			var run runKey
			copy(run[:], id[:])
			pos, visible := positions[run]
			if !visible {
				continue
			}
			var fact ingest.Observation
			if err := json.Unmarshal(facts.Get(id[:]), &fact); err != nil {
				return 0, err
			}
			if fact.ObservedAt != nil && fact.ObservedAt.After(at) {
				continue
			}
			batches[pos].Observations = append(batches[pos].Observations, fact)
			count++
			more, err := relationships(fact)
			if err != nil {
				return 0, err
			}
			for _, ref := range more {
				if !seenKeys[ref] {
					seenKeys[ref] = true
					queue = append(queue, ref)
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
	r := s.Report
	out := Page{Schema: "catchclaw.refund-stream-page/v1", Generation: s.Generation, RootTaskID: r.RootTaskID,
		TenantID: r.TenantID, Region: r.Region, Scope: r.Scope,
		At: r.At, KnownAt: r.KnownAt, Decision: s.Decision, ReasonCodes: r.ReasonCodes, CoverageGaps: s.Gaps,
		TransactionCount: r.TransactionCount, Currency: r.Currency, GrossMinor: r.GrossMinor, NetMinor: r.NetMinor,
		ExcessMinor: r.ExcessMinor, Evidence: []verification.BehaviorCitation{}, ComparedFullReplay: s.ComparedFullReplay}
	seen := make(map[verification.BehaviorCitation]bool)
	for _, item := range r.Timeline {
		for _, ref := range item.Citations {
			if seen[ref] {
				continue
			}
			if len(out.Evidence) == 50 {
				out.MoreEvidence = true
				break
			}
			seen[ref] = true
			out.Evidence = append(out.Evidence, ref)
		}
		if out.MoreEvidence {
			break
		}
	}
	digest, err := evidence.HashValue(r)
	out.FullReportDigest = digest
	return out, err
}
