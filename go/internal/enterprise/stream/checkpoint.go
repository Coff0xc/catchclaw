package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

const (
	// The v1 catalog predates finding-only citations and propagation of
	// uncertain currency to root amounts. Rebuild these derived pages from
	// the original store. The public page contract and bucket stay unchanged.
	checkpointSchema = "catchclaw.refund-checkpoint/v2"
	firstPageSchema  = "catchclaw.refund-stream-page/v1"
)

var (
	checkpointBucket = []byte("refund-first-pages/v1")
	checkpointHeader = []byte("catalog")
)

type CheckpointReport struct {
	Schema       string        `json:"schema"`
	Generation   uint64        `json:"generation"`
	At           time.Time     `json:"at"`
	KnownAt      time.Time     `json:"known_at"`
	Tasks        int           `json:"tasks"`
	Bytes        int           `json:"segment_bytes"`
	Segments     int           `json:"segments"`
	CatalogBytes int           `json:"catalog_bytes"`
	PageDigest   string        `json:"ordered_page_digest"`
	Scan         time.Duration `json:"scan_ns"`
	Project      time.Duration `json:"project_ns"`
	Commit       time.Duration `json:"commit_ns"`
}

type checkpointCatalog struct {
	Schema       string        `json:"schema"`
	PageSchema   string        `json:"page_schema"`
	ReportSchema string        `json:"report_schema"`
	Rules        string        `json:"rules"`
	TenantID     string        `json:"tenant_id"`
	Region       string        `json:"region"`
	Scope        ingest.Scope  `json:"scope"`
	Policy       string        `json:"policy"`
	Coverage     string        `json:"coverage"`
	Transaction  int           `json:"transaction"`
	Generation   uint64        `json:"generation"`
	At           time.Time     `json:"at"`
	KnownAt      time.Time     `json:"known_at"`
	Bytes        int           `json:"bytes"`
	Tasks        int           `json:"tasks"`
	Sources      []pageSource  `json:"sources"`
	Segments     []pageSegment `json:"segments"`
}

func (s *Store) authorizeCheckpoint(tx *bolt.Tx) error {
	meta := tx.Bucket(metaBucket)
	if meta == nil || !bytes.Equal(meta.Get(policyKey), []byte(s.identity)) {
		return fmt.Errorf("refund policy changed")
	}
	found := false
	for _, source := range s.policy.Sources {
		if source.Scope == s.scope {
			if _, err := s.policy.Authorize(source.ID, s.policy.Region); err != nil {
				return err
			}
			found = true
		}
	}
	if !found {
		return fmt.Errorf("refund checkpoint has no authorized sources")
	}
	return nil
}

// A page contains the complete report digest. Even otherwise unrelated new
// sources may change report coverage. Never promote a page across commits.
func (s *Store) checkpointCoverage(ctx context.Context, tx *bolt.Tx, generation uint64, at, knownAt time.Time) (*runSnapshot, string, error) {
	if err := s.authorizeCheckpoint(tx); err != nil {
		return nil, "", err
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	// Recheck the authoritative headers independently of the query cache.
	visible, err := s.readVisibleRuns(ctx, tx, generation, sortableTime(knownAt))
	if err != nil {
		return nil, "", err
	}
	gaps, err := s.activeGaps(ctx, tx, at, knownAt)
	if err != nil {
		return nil, "", err
	}
	digest, err := evidence.HashValue(struct {
		Visible []ingest.Batch
		Gaps    []SourceSignal
	}{visible.batches, gaps})
	return visible, digest, err
}

type checkpointTask struct {
	id  string
	key relationKey
}

func checkpointTasks(ctx context.Context, tx *bolt.Tx, visible *runSnapshot, at time.Time) ([]checkpointTask, error) {
	// Discover names from the authoritative observations, including children,
	// parent aliases and components too large for the packed task index.
	seen := map[relationKey]string{}
	err := tx.Bucket(factBucket).ForEach(func(key, raw []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(key) != len(factKey{}) {
			return fmt.Errorf("invalid refund fact key")
		}
		pos, ok := visible.positions[runKey(key[:len(runKey{})])]
		if !ok || !behaviorFormat(visible.batches[pos].Run.Format) {
			return nil
		}
		var row struct {
			ObservedAt  *time.Time `json:"observed_at"`
			SourceRunID string     `json:"source_run_id"`
			Facts       struct {
				Task   string `json:"task_id"`
				Parent string `json:"parent_task_id"`
			} `json:"facts"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			return err
		}
		if row.SourceRunID != visible.batches[pos].Run.RunID {
			return fmt.Errorf("refund task run mismatch")
		}
		if row.ObservedAt != nil && row.ObservedAt.After(at) {
			return nil
		}
		for _, id := range []string{row.Facts.Task, row.Facts.Parent} {
			if id == "" {
				continue
			}
			ref := relation('t', id)
			if strings.TrimSpace(id) != id || (seen[ref] != "" && seen[ref] != id) {
				return fmt.Errorf("ambiguous refund task")
			}
			seen[ref] = id
			if len(seen) > maxCheckpointTasks {
				return fmt.Errorf("refund checkpoint exceeds task budget")
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	tasks := make([]checkpointTask, 0, len(seen))
	for key, id := range seen {
		tasks = append(tasks, checkpointTask{id, key})
	}
	slices.SortFunc(tasks, func(a, b checkpointTask) int { return bytes.Compare(a.key[:], b.key[:]) })
	return tasks, nil
}

// BuildCheckpoint materializes all eligible task pages for one explicit pair
// of cutoffs. No write lock is held during evaluation. Any intervening commit
// aborts publication and a failed build never replaces a working checkpoint.
func (s *Store) BuildCheckpoint(ctx context.Context, at, knownAt time.Time) (CheckpointReport, error) {
	if knownAt.IsZero() {
		knownAt = at
	}
	if at.IsZero() || knownAt.Before(at) {
		return CheckpointReport{}, fmt.Errorf("ordered refund checkpoint cutoffs are required")
	}
	c := &checkpointCatalog{Schema: checkpointSchema, PageSchema: firstPageSchema, ReportSchema: verification.BehaviorReportSchema,
		Rules: verification.BehaviorRuleRevision, TenantID: s.policy.TenantID, Region: s.policy.Region, Scope: s.scope, Policy: s.identity,
		At: at.UTC(), KnownAt: knownAt.UTC()}
	var tasks []checkpointTask
	start := time.Now()
	err := s.db.View(func(tx *bolt.Tx) error {
		c.Generation = tx.Bucket(metaBucket).Sequence()
		c.Transaction = tx.ID() + 1
		visible, digest, err := s.checkpointCoverage(ctx, tx, c.Generation, c.At, c.KnownAt)
		if err != nil {
			return err
		}
		c.Coverage = digest
		tasks, err = checkpointTasks(ctx, tx, visible, c.At)
		return err
	})
	if err != nil {
		return CheckpointReport{}, err
	}
	c.Tasks = len(tasks)
	report := CheckpointReport{Schema: "catchclaw.refund-checkpoint-build/v1", At: c.At, KnownAt: c.KnownAt,
		Generation: c.Generation, Tasks: c.Tasks, Scan: time.Since(start)}
	start = time.Now()
	packer := pagePacker{catalog: c, sources: map[pageSource]uint32{}}
	hash := sha256.New()
	for startIndex := 0; startIndex < len(tasks); startIndex += 96 {
		window := tasks[startIndex:min(startIndex+96, len(tasks))]
		pages, err := s.projectPages(ctx, window, c)
		if err != nil {
			return CheckpointReport{}, err
		}
		for _, page := range pages {
			if err := packer.add(page); err != nil {
				return CheckpointReport{}, err
			}
			last := packer.entries[len(packer.entries)-1]
			_, _ = hash.Write(last.task[:])
			_, _ = hash.Write(last.hash[:])
		}
	}
	packer.flush()
	report.Bytes, report.Segments = c.Bytes, len(c.Segments)
	report.PageDigest = evidence.HashPrefix + hex.EncodeToString(hash.Sum(nil))
	report.Project = time.Since(start)
	start = time.Now()
	header, err := c.encode()
	if err != nil {
		return CheckpointReport{}, err
	}
	report.CatalogBytes = len(header)
	if err := s.db.Update(func(tx *bolt.Tx) error { return packer.commit(ctx, tx, header) }); err != nil {
		return CheckpointReport{}, err
	}
	report.Commit = time.Since(start)
	return report, nil
}

func (c *checkpointCatalog) encode() ([]byte, error) {
	catalog, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	if len(catalog) > maxCatalogBytes-sha256.Size {
		return nil, fmt.Errorf("refund checkpoint catalog exceeds budget")
	}
	digest := sha256.Sum256(catalog)
	return append(digest[:], catalog...), nil
}

func (s *Store) projectPages(ctx context.Context, tasks []checkpointTask, c *checkpointCatalog) ([]Page, error) {
	pages := make([]Page, len(tasks))
	errs := make([]error, len(tasks))
	workers := min(6, len(tasks))
	var done sync.WaitGroup
	for worker := range workers {
		done.Go(func() {
			for i := worker; i < len(tasks); i += workers {
				snapshot, err := s.QueryWithOptions(ctx, tasks[i].id, c.At, c.KnownAt, QueryOptions{ReadSegments: true})
				if err != nil {
					errs[i] = err
					return
				}
				if snapshot.Generation != c.Generation {
					errs[i] = fmt.Errorf("refund generation changed during checkpoint build")
					return
				}
				pages[i], errs[i] = snapshot.FirstPage()
				if errs[i] != nil {
					return
				}
			}
		})
	}
	done.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return pages, nil
}

func (p *pagePacker) commit(ctx context.Context, tx *bolt.Tx, header []byte) error {
	c := p.catalog
	if tx.ID() != c.Transaction || tx.Bucket(metaBucket).Sequence() != c.Generation || !bytes.Equal(tx.Bucket(metaBucket).Get(policyKey), []byte(c.Policy)) {
		return fmt.Errorf("refund state changed during checkpoint build")
	}
	// This maintenance transaction changes no evidence. Rebind only a
	// previously valid run summary, preserving the normal incremental path.
	if err := pendingDelta(tx).publish(tx); err != nil {
		return err
	}
	if tx.Bucket(checkpointBucket) != nil {
		if err := tx.DeleteBucket(checkpointBucket); err != nil {
			return err
		}
	}
	dest, err := tx.CreateBucket(checkpointBucket)
	if err != nil {
		return err
	}
	if err := dest.SetSequence(c.Generation); err != nil {
		return err
	}
	if err := dest.Put(checkpointHeader, header); err != nil {
		return err
	}
	for i, part := range c.Segments {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := dest.Put(part.Hash[:], p.segments[i]); err != nil {
			return err
		}
	}
	return ctx.Err()
}
