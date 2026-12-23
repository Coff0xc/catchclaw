package verification

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

type Coverage struct {
	Format   string   `json:"format"`
	SourceID string   `json:"source_id,omitempty"`
	State    string   `json:"state"`
	Sampling string   `json:"sampling,omitempty"`
	RunRefs  []string `json:"source_run_refs,omitempty"`
}

type observation[T any] struct {
	value T
	at    *time.Time
	facts json.RawMessage
	refs  []string
}

// Events are joined within one tenant, region and connector. The source's
// stable event ID deduplicates repeats across export revisions.
func collect[T any](catalog inventory.Snapshot, sources []ingest.Source, batches []ingest.Batch, format, kind string) (Coverage, []observation[T], error) {
	coverage := Coverage{Format: format, State: "not_configured"}
	for _, source := range sources {
		if source.Schema != format || source.Scope != catalog.Scope {
			continue
		}
		if coverage.SourceID != "" {
			return Coverage{Format: format, State: "ambiguous_source"}, nil, nil
		}
		coverage.SourceID, coverage.State = source.ID, "not_connected"
	}
	if coverage.SourceID == "" {
		return coverage, nil, nil
	}
	events := map[string]observation[T]{}
	for _, batch := range batches {
		run := batch.Run
		if run.TenantID != catalog.TenantID || run.Region != catalog.Region || run.Scope != catalog.Scope ||
			run.SourceID != coverage.SourceID || run.Format != format || !ingest.VisibleAt(run, catalog.At) {
			continue
		}
		coverage.add(run)
		for _, item := range batch.Observations {
			if item.ObservedAt != nil && item.ObservedAt.After(catalog.At) {
				continue
			}
			if item.Kind != kind || item.ExternalEventID == "" {
				return coverage, nil, fmt.Errorf("malformed %s evidence", kind)
			}
			entry, exists := events[item.ExternalEventID]
			if exists && (!equalTime(entry.at, item.ObservedAt) || !bytes.Equal(entry.facts, item.Facts)) {
				return coverage, nil, fmt.Errorf("conflicting replay in %s evidence", kind)
			}
			if !exists {
				var value T
				if json.Unmarshal(item.Facts, &value) != nil {
					return coverage, nil, fmt.Errorf("malformed %s evidence", kind)
				}
				entry = observation[T]{value: value, at: item.ObservedAt, facts: item.Facts}
			}
			entry.refs = append(entry.refs, item.ID)
			events[item.ExternalEventID] = entry
		}
	}
	keys := make([]string, 0, len(events))
	for id := range events {
		keys = append(keys, id)
	}
	slices.Sort(keys)
	out := make([]observation[T], 0, len(keys))
	for _, id := range keys {
		entry := events[id]
		entry.refs = sortedUnique(entry.refs)
		out = append(out, entry)
	}
	coverage.RunRefs = sortedUnique(coverage.RunRefs)
	return coverage, out, nil
}

func (c *Coverage) add(run ingest.SourceRun) {
	c.RunRefs = append(c.RunRefs, run.RunID)
	if c.State == "not_connected" {
		c.State = "reported"
	}
	if run.Completeness != "complete" || run.Mode != "full" || run.EndedAt == nil {
		c.State = "limited"
	}
	switch {
	case c.Sampling == "sampled", run.Sampling == "":
	case c.Sampling == "", run.Sampling == "sampled":
		c.Sampling = run.Sampling
	case run.Sampling == "unknown":
		c.Sampling = "unknown"
	}
}

func equalTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

func sortedUnique(values []string) []string {
	slices.Sort(values)
	return slices.Compact(values)
}
