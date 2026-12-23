package sourceview

import (
	"fmt"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

type Coverage struct {
	Role         string `json:"role"`
	State        string `json:"state"`
	SourceID     string `json:"source_id,omitempty"`
	AuthorityRef string `json:"authority_ref,omitempty"`
	SourceRun    string `json:"source_run_ref,omitempty"`
}

type Citation struct {
	Role        string    `json:"role"`
	SourceRun   string    `json:"source_run_ref"`
	Observation string    `json:"observation_ref"`
	Revision    string    `json:"source_revision"`
	ObservedAt  time.Time `json:"observed_at"`
}

type Query struct {
	inventory.Query
	KnownAt time.Time
	MaxAge  time.Duration
}

type Checkpoints struct {
	BeforeAt, BeforeKnownAt time.Time
	FollowAt, FollowKnownAt time.Time
}

type sourceFact interface{ Valid() bool }

type Row[T sourceFact] struct {
	Fact  T
	Proof Citation
}

type Snapshot[T sourceFact] struct {
	Coverage Coverage
	Rows     []Row[T]
}

func Read[T sourceFact](q Query, policy ingest.Policy, batches []ingest.Batch, role, schema, kind string) (Snapshot[T], error) {
	view := Snapshot[T]{Coverage: Coverage{Role: role, State: "not_registered"}}
	for _, source := range policy.Sources {
		if source.Schema != schema || source.Scope != q.Scope {
			continue
		}
		if _, err := policy.Authorize(source.ID, q.Region); err != nil {
			return view, err
		}
		if view.Coverage.SourceID != "" {
			view.Coverage = Coverage{Role: role, State: "ambiguous_source"}
			return view, nil
		}
		view.Coverage = Coverage{Role: role, State: "not_observed", SourceID: source.ID, AuthorityRef: source.AuthorityRef}
	}
	if !ingest.EvidenceReference(view.Coverage.AuthorityRef) {
		if view.Coverage.SourceID != "" {
			view.Coverage.State = "authority_unregistered"
		}
		return view, nil
	}
	var best *ingest.Batch
	tied := false
	for i, batch := range batches {
		run := batch.Run
		if run.TenantID != q.TenantID || run.Region != q.Region || run.Scope != q.Scope ||
			run.SourceID != view.Coverage.SourceID || run.Format != schema {
			continue
		}
		if run.Schema != ingest.SourceRunSchema || run.Purpose != policy.Purpose || run.DataClass != policy.DataClass ||
			run.StartedAt == nil || run.EndedAt == nil || run.StartedAt.After(*run.EndedAt) {
			return view, fmt.Errorf("invalid %s snapshot run", role)
		}
		if run.StartedAt.After(q.At) || run.EndedAt.After(q.KnownAt) {
			continue
		}
		switch {
		case best == nil || run.StartedAt.After(*best.Run.StartedAt):
			best, tied = &batches[i], false
		case run.StartedAt.Equal(*best.Run.StartedAt) && run.RunID != best.Run.RunID:
			tied = true
		}
	}
	if best == nil {
		return view, nil
	}
	if tied {
		view.Coverage.State = "ambiguous_snapshot"
		return view, nil
	}
	view.Coverage.SourceRun = best.Run.RunID
	if best.Run.Completeness != "complete" || best.Run.Mode != "full" {
		view.Coverage.State = "incomplete_snapshot"
		return view, nil
	}
	if best.Run.StartedAt.Before(q.At.Add(-q.MaxAge)) {
		view.Coverage.State = "stale_snapshot"
		return view, nil
	}
	view.Coverage.State = "reported"
	for _, row := range best.Observations {
		var fact T
		if row.Kind != kind || row.Scope != q.Scope || row.SourceRunID != best.Run.RunID || row.ObservedAt == nil ||
			row.ObservedAt.Before(*best.Run.StartedAt) || row.ObservedAt.After(*best.Run.EndedAt) ||
			ingest.DecodeDocument(row.Facts, &fact) != nil || !fact.Valid() {
			return view, fmt.Errorf("invalid %s snapshot observation", role)
		}
		if row.ObservedAt.After(q.At) {
			// A snapshot that was still changing at the effective cutoff
			// cannot prove completeness at that time.
			view.Coverage.State = "snapshot_after_cutoff"
			view.Rows = nil
			return view, nil
		}
		view.Rows = append(view.Rows, Row[T]{fact, Citation{role, best.Run.RunID, row.ID, row.Revision, *row.ObservedAt}})
	}
	return view, nil
}

func Independent(views []Coverage) bool {
	authorities := map[string]bool{}
	for _, view := range views {
		if view.AuthorityRef == "" {
			continue
		}
		key := strings.ToLower(view.AuthorityRef)
		if authorities[key] {
			return false
		}
		authorities[key] = true
	}
	return true
}
