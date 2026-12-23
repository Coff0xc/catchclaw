package perimeter

import (
	"fmt"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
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

type sourceFact interface{ Valid() bool }

type sourced[T sourceFact] struct {
	fact  T
	proof Citation
}

type sourceView[T sourceFact] struct {
	coverage Coverage
	rows     []sourced[T]
}

func readSource[T sourceFact](q Query, policy ingest.Policy, batches []ingest.Batch, role, schema, kind string) (sourceView[T], error) {
	view := sourceView[T]{coverage: Coverage{Role: role, State: "not_registered"}}
	for _, source := range policy.Sources {
		if source.Schema != schema || source.Scope != q.Scope {
			continue
		}
		if _, err := policy.Authorize(source.ID, q.Region); err != nil {
			return view, err
		}
		if view.coverage.SourceID != "" {
			view.coverage = Coverage{Role: role, State: "ambiguous_source"}
			return view, nil
		}
		view.coverage = Coverage{Role: role, State: "not_observed", SourceID: source.ID, AuthorityRef: source.AuthorityRef}
	}
	if !ingest.IngressReference(view.coverage.AuthorityRef) {
		if view.coverage.SourceID != "" {
			view.coverage.State = "authority_unregistered"
		}
		return view, nil
	}
	var best *ingest.Batch
	tied := false
	for i, batch := range batches {
		run := batch.Run
		if run.TenantID != q.TenantID || run.Region != q.Region || run.Scope != q.Scope ||
			run.SourceID != view.coverage.SourceID || run.Format != schema {
			continue
		}
		if run.Schema != ingest.SourceRunSchema || run.Purpose != policy.Purpose || run.DataClass != policy.DataClass ||
			run.StartedAt == nil || run.EndedAt == nil || run.StartedAt.After(*run.EndedAt) {
			return view, fmt.Errorf("invalid %s ingress run", role)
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
		view.coverage.State = "ambiguous_snapshot"
		return view, nil
	}
	view.coverage.SourceRun = best.Run.RunID
	if best.Run.Completeness != "complete" || best.Run.Mode != "full" {
		view.coverage.State = "incomplete_snapshot"
		return view, nil
	}
	if best.Run.StartedAt.Before(q.At.Add(-q.MaxAge)) {
		view.coverage.State = "stale_snapshot"
		return view, nil
	}
	view.coverage.State = "reported"
	for _, row := range best.Observations {
		var fact T
		if row.Kind != kind || row.Scope != q.Scope || row.SourceRunID != best.Run.RunID || row.ObservedAt == nil ||
			row.ObservedAt.Before(*best.Run.StartedAt) || row.ObservedAt.After(*best.Run.EndedAt) ||
			ingest.DecodeDocument(row.Facts, &fact) != nil || !fact.Valid() {
			return view, fmt.Errorf("invalid %s ingress observation", role)
		}
		if row.ObservedAt.After(q.At) {
			// A snapshot that was still changing at the effective cutoff
			// cannot prove completeness at that time.
			view.coverage.State = "snapshot_after_cutoff"
			view.rows = nil
			return view, nil
		}
		view.rows = append(view.rows, sourced[T]{fact, Citation{role, best.Run.RunID, row.ID, row.Revision, *row.ObservedAt}})
	}
	return view, nil
}

func independent(views []Coverage) bool {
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

func byEndpoint[T sourceFact](rows []sourced[T], endpoint string, identify func(T) ingest.IngressBinding) (sourced[T], string) {
	var hit sourced[T]
	found := false
	for _, row := range rows {
		if identify(row.fact).EndpointID != endpoint {
			continue
		}
		if found {
			return sourced[T]{}, "ambiguous_endpoint"
		}
		hit, found = row, true
	}
	if !found {
		return hit, "endpoint_not_observed"
	}
	return hit, ""
}
