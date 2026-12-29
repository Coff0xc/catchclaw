package stream

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

var (
	taskDirectory = []byte("refund-task-directory/v1")
	taskBlocks    = []byte("refund-task-blocks/v1")
)

// Large connected components (e.g. a correlation shared across a fleet) keep
// using the event index. No task is truncated to fit a packed read.
const maxBlockBytes = 4 << 20

type TaskIndexReport struct {
	Schema          string `json:"schema"`
	Generation      uint64 `json:"generation"`
	Tasks           int    `json:"tasks"`
	Blocks          int    `json:"blocks"`
	Observations    int    `json:"observations"`
	SkippedTasks    int    `json:"skipped_tasks"`
	CompressedBytes int64  `json:"compressed_bytes"`
	CompactTasks    int    `json:"compact_tasks,omitempty"`
	CompactBytes    int    `json:"compact_reference_bytes,omitempty"`
}

type taskGroup struct {
	tasks []relationKey
	rows  [][]byte
	size  int
}

// BuildTaskIndex creates an optional read model inside the authorized store.
// All original observations, relationships and the source generation remain
// untouched. A canceled or failed build rolls back to the previous generation.
func (s *Store) BuildTaskIndex(ctx context.Context) (TaskIndexReport, error) {
	return s.buildTaskIndex(ctx, false)
}

// BuildCompactTaskIndex explicitly requests the additional reference layout.
// Readers can still use the original task directory and block checks.
func (s *Store) BuildCompactTaskIndex(ctx context.Context) (TaskIndexReport, error) {
	return s.buildTaskIndex(ctx, true)
}

func (s *Store) buildTaskIndex(ctx context.Context, compact bool) (TaskIndexReport, error) {
	report := TaskIndexReport{Schema: "catchclaw.refund-task-index/v1"}
	err := s.db.Update(func(tx *bolt.Tx) error {
		report.Generation = tx.Bucket(metaBucket).Sequence()
		if err := tx.Bucket(metaBucket).Delete(taskDeltaKey); err != nil {
			return err
		}
		if err := tx.Bucket(metaBucket).Delete(taskTailKey); err != nil {
			return err
		}
		for _, name := range [][]byte{packedTailBucket, packedBaseBucket} {
			if tx.Bucket(name) != nil {
				if err := tx.DeleteBucket(name); err != nil {
					return err
				}
			}
		}
		groups, err := collectGroups(ctx, tx.Bucket(factBucket))
		if err != nil {
			return err
		}
		for _, name := range [][]byte{taskDirectory, taskBlocks} {
			if tx.Bucket(name) != nil {
				if err := tx.DeleteBucket(name); err != nil {
					return err
				}
			}
			b, err := tx.CreateBucket(name)
			if err != nil {
				return err
			}
			if err := b.SetSequence(report.Generation); err != nil {
				return err
			}
		}
		directory := tx.Bucket(taskDirectory)
		if err := writeGroups(ctx, directory, tx.Bucket(taskBlocks), groups, &report); err != nil {
			return err
		}
		if !compact {
			return writeCompactReferences(ctx, tx, report.Generation, report.Generation, nil)
		}
		raw, count, err := encodeCompactReferences(ctx, directory)
		if err != nil {
			return err
		}
		report.CompactTasks, report.CompactBytes = count, len(raw)
		return writeCompactReferences(ctx, tx, report.Generation, report.Generation, raw)
	})
	if err != nil {
		return TaskIndexReport{}, err
	}
	s.preloaded.Store(nil)
	s.delta.Store(nil)
	s.compact.cached.Store(nil)
	s.segments.mu.Lock()
	s.segments.catalog = nil
	s.segments.mu.Unlock()
	return report, nil
}

func collectGroups(ctx context.Context, facts *bolt.Bucket) ([]*taskGroup, error) {
	var graph components
	var rows [][]byte
	tasks := map[relationKey]int{}
	err := facts.ForEach(func(key, raw []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(key) != len(factKey{}) {
			return fmt.Errorf("malformed refund fact key")
		}
		var o ingest.Observation
		if err := json.Unmarshal(raw, &o); err != nil {
			return err
		}
		refs, count, err := links(o)
		if err != nil || len(refs) == 0 {
			return err
		}
		id := graph.add(refs)
		for _, task := range refs[:count] {
			tasks[task] = id
		}
		// References into the mmap live only inside the build transaction.
		rows = append(rows, raw)
		return nil
	})
	if err != nil {
		return nil, err
	}
	byRoot := map[int]*taskGroup{}
	var groups []*taskGroup
	for key, id := range tasks {
		root := graph.root(id)
		if byRoot[root] == nil {
			byRoot[root] = &taskGroup{}
			groups = append(groups, byRoot[root])
		}
		group := byRoot[root]
		group.tasks = append(group.tasks, key)
	}
	for i, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		group := byRoot[graph.root(i)]
		if group == nil || group.size > maxBlockBytes {
			continue
		}
		group.size += len(row) + 1
		if group.size > maxBlockBytes {
			group.rows = nil
			continue
		}
		group.rows = append(group.rows, row)
	}
	// Keep the input ordering stable across builds, including shared tasks.
	for _, group := range groups {
		slices.SortFunc(group.tasks, func(a, b relationKey) int { return bytes.Compare(a[:], b[:]) })
	}
	slices.SortFunc(groups, func(a, b *taskGroup) int { return bytes.Compare(a.tasks[0][:], b.tasks[0][:]) })
	return groups, nil
}

func writeGroups(ctx context.Context, directory, blocks *bolt.Bucket, groups []*taskGroup, report *TaskIndexReport) error {
	writer, err := flate.NewWriter(nil, flate.BestSpeed)
	if err != nil {
		return err
	}
	var raw bytes.Buffer
	packed := segmentWriter{directory: directory, blocks: blocks}
	for _, group := range groups {
		if err := ctx.Err(); err != nil {
			return err
		}
		if group.size > maxBlockBytes {
			report.SkippedTasks += len(group.tasks)
			continue
		}
		raw.Reset()
		for _, row := range group.rows {
			raw.Write(row)
			raw.WriteByte('\n')
		}
		var compressed bytes.Buffer
		writer.Reset(&compressed)
		if _, err := writer.Write(raw.Bytes()); err != nil {
			return err
		}
		if err := writer.Close(); err != nil {
			return err
		}
		if err := packed.add(group.tasks, compressed.Bytes()); err != nil {
			return err
		}
		report.Blocks++
		report.Tasks += len(group.tasks)
		report.Observations += len(group.rows)
		report.CompressedBytes += int64(compressed.Len())
	}
	if err := packed.flush(); err != nil {
		return err
	}
	return ctx.Err()
}
