package sourceview

import (
	"fmt"
	"reflect"
	"slices"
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

// Ordered checks both clocks even when missing evidence will prevent a
// follow-up from running. An omitted knowledge time means the effective time.
func (c Checkpoints) Ordered(applied, readback, known time.Time) bool {
	if c.BeforeKnownAt.IsZero() {
		c.BeforeKnownAt = c.BeforeAt
	}
	if known.IsZero() {
		known = readback
	}
	if c.BeforeAt.IsZero() || !c.BeforeAt.Before(applied) || !applied.Before(readback) ||
		c.BeforeKnownAt.Before(c.BeforeAt) || c.BeforeKnownAt.After(applied) || known.Before(readback) {
		return false
	}
	if c.FollowAt.IsZero() {
		return c.FollowKnownAt.IsZero()
	}
	if c.FollowKnownAt.IsZero() {
		c.FollowKnownAt = c.FollowAt
	}
	return readback.Before(c.FollowAt) && !c.FollowKnownAt.Before(c.FollowAt) && !c.FollowKnownAt.Before(known)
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
	return readSnapshot[T](q, policy, batches, role, schema, kind, policy.Authorize)
}

// ReadSupplyReview shares the existing snapshot selection while preserving a
// separate route for operator-authorized local supply evidence.
func ReadSupplyReview[T sourceFact](q Query, policy ingest.Policy, batches []ingest.Batch, role, schema, kind string) (Snapshot[T], error) {
	if policy.Purpose != ingest.SupplyReviewPurpose {
		return Snapshot[T]{}, fmt.Errorf("supply review registration required")
	}
	switch schema {
	case ingest.SupplyInventorySchema, ingest.SupplyRuntimeSchema, ingest.SupplyAdvisorySchema, ingest.SupplyAdvisoryV2Schema:
	default:
		return Snapshot[T]{}, fmt.Errorf("source format is outside supply review")
	}
	return readSnapshot[T](q, policy, batches, role, schema, kind, policy.AuthorizeSupplyReview)
}

// ReadPerimeterReview reads previously provided asset, gateway and external
// observation exports through their dedicated local authorization route.
func ReadPerimeterReview[T sourceFact](q Query, policy ingest.Policy, batches []ingest.Batch, role, schema, kind string) (Snapshot[T], error) {
	if policy.Purpose != ingest.PerimeterReviewPurpose {
		return Snapshot[T]{}, fmt.Errorf("perimeter review registration required")
	}
	switch schema {
	case ingest.IngressAssetsSchema, ingest.IngressGatewaySchema, ingest.IngressObserverSchema:
	default:
		return Snapshot[T]{}, fmt.Errorf("source format is outside perimeter review")
	}
	return readSnapshot[T](q, policy, batches, role, schema, kind, policy.AuthorizePerimeterReview)
}

func readSnapshot[T sourceFact](q Query, policy ingest.Policy, batches []ingest.Batch, role, schema, kind string,
	authorize func(string, string) (ingest.Route, error)) (Snapshot[T], error) {
	view := Snapshot[T]{Coverage: Coverage{Role: role, State: "not_registered"}}
	if q.TenantID == "" || q.TenantID != policy.TenantID || q.Region == "" || q.Region != policy.Region {
		return view, fmt.Errorf("snapshot scope does not match policy")
	}
	for _, source := range policy.Sources {
		if source.Schema != schema || source.Scope != q.Scope {
			continue
		}
		if _, err := authorize(source.ID, q.Region); err != nil {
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
	matches := func(r *ingest.SourceRun) bool {
		return r.TenantID == q.TenantID && r.Region == q.Region && r.Scope == q.Scope &&
			r.SourceID == view.Coverage.SourceID && r.Format == schema
	}
	visible := func(r *ingest.SourceRun) bool {
		return !r.StartedAt.After(q.At) && !r.EndedAt.After(q.KnownAt)
	}
	var best *ingest.Batch
	tied := false
	for i := range batches {
		run := &batches[i].Run
		if !matches(run) {
			continue
		}
		if run.Schema != ingest.SourceRunSchema || run.Purpose != policy.Purpose || run.DataClass != policy.DataClass ||
			run.StartedAt == nil || run.EndedAt == nil || run.StartedAt.After(*run.EndedAt) {
			return view, fmt.Errorf("invalid %s snapshot run", role)
		}
		if !visible(run) {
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
	// The run ID identifies a batch and page, not their contents. Check
	// all visible uses of the winning ID, including a retry that moved
	// its own start time. A distinct newer snapshot supersedes old ties.
	if !tied {
		for i := range batches {
			other := &batches[i]
			if other != best && other.Run.RunID == best.Run.RunID && matches(&other.Run) && visible(&other.Run) &&
				!sameReceipt(best, other) {
				tied = true
				break
			}
		}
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

// Normalize sorts observations by ID. The local ingestion clock can differ
// on a retry. Compare the normalized rows as well as the export digest so a
// missing or altered row is never selected by arrival order.
func sameReceipt(a, b *ingest.Batch) bool {
	return reflect.DeepEqual(a.Run, b.Run) && slices.EqualFunc(a.Observations, b.Observations, func(x, y ingest.Observation) bool {
		x.IngestedAt, y.IngestedAt = time.Time{}, time.Time{}
		return reflect.DeepEqual(x, y)
	})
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
