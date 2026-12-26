package sourceview

import (
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

type receipt struct {
	Value string `json:"value"`
}

func (r receipt) Valid() bool { return r.Value != "" }

func receiptFixture() (Query, ingest.Policy, ingest.Batch) {
	at := time.Date(2026, 12, 20, 12, 20, 0, 0, time.UTC)
	scope := ingest.Scope{Environment: "prod-sim", Connector: "public-ingress"}
	q := Query{Query: inventory.Query{TenantID: "demo", Region: "eu-demo", Scope: scope, At: at}, KnownAt: at, MaxAge: time.Hour}
	p := ingest.Policy{Schema: ingest.PolicySchema, TenantID: q.TenantID, Region: q.Region, Purpose: "risk_assessment", DataClass: "synthetic",
		Sources: []ingest.Source{{ID: "business", Schema: ingest.IngressCanarySchema, Scope: scope, AuthorityRef: "team-a"}}}
	b := ingest.Batch{Run: ingest.SourceRun{
		Schema: ingest.SourceRunSchema, RunID: "batch-1", TenantID: q.TenantID, Region: q.Region, SourceID: "business", Scope: scope,
		Format: ingest.IngressCanarySchema, Mode: "full", StartedAt: &at, EndedAt: &at, Completeness: "complete",
		Purpose: p.Purpose, DataClass: p.DataClass, InputDigest: "digest-a",
	}, Observations: []ingest.Observation{{ID: "event-1", SourceRunID: "batch-1", Scope: scope, Kind: "receipt", ObservedAt: &at,
		Revision: "v1", IngestedAt: at, Facts: []byte(`{"value":"passed"}`)}}}
	return q, p, b
}

func read(q Query, p ingest.Policy, b ...ingest.Batch) (Snapshot[receipt], error) {
	return Read[receipt](q, p, b, "business", ingest.IngressCanarySchema, "receipt")
}

func expect(t *testing.T, q Query, p ingest.Policy, state string, batches ...ingest.Batch) {
	t.Helper()
	s, err := read(q, p, batches...)
	if err != nil || s.Coverage.State != state {
		t.Fatalf("got %s, %v, want %s", s.Coverage.State, err, state)
	}
	if state == "reported" {
		if len(s.Rows) != 1 || s.Rows[0].Fact.Value != "passed" || s.Rows[0].Proof.SourceRun != s.Coverage.SourceRun {
			t.Fatalf("inconsistent evidence: %+v", s)
		}
	} else if len(s.Rows) > 0 || (state == "ambiguous_snapshot" && s.Coverage.SourceRun != "") {
		t.Fatalf("unexpected evidence: %+v", s)
	}
}

func TestVisibleRunRetries(t *testing.T) {
	q, p, b := receiptFixture()
	earlier, later := q.At.Add(-time.Minute), q.At.Add(time.Minute)
	again := b
	again.Observations = slices.Clone(b.Observations)
	again.Observations[0].IngestedAt = later
	expect(t, q, p, "reported", b, again)
	if !again.Observations[0].IngestedAt.Equal(later) {
		t.Fatal("reader mutated ingest time")
	}
	corrected := b
	corrected.Run.RunID, corrected.Run.InputDigest = "batch-2", "digest-c"
	corrected.Run.StartedAt, corrected.Run.EndedAt = &later, &later
	corrected.Observations = slices.Clone(b.Observations)
	corrected.Observations[0].SourceRunID, corrected.Observations[0].ObservedAt = "batch-2", &later
	after := q
	after.At, after.KnownAt = later, later
	for name, change := range map[string]func(*ingest.Batch){
		"input":    func(c *ingest.Batch) { c.Run.InputDigest = "digest-b" },
		"time":     func(c *ingest.Batch) { c.Run.StartedAt = &earlier },
		"tie":      func(c *ingest.Batch) { c.Run.RunID = "other" },
		"partial":  func(c *ingest.Batch) { c.Run.Completeness = "partial" },
		"missing":  func(c *ingest.Batch) { c.Observations = nil },
		"revision": func(c *ingest.Batch) { c.Observations[0].Revision = "v2" },
		"facts":    func(c *ingest.Batch) { c.Observations[0].Facts = []byte(`{"value":"failed"}`) },
	} {
		t.Run(name, func(t *testing.T) {
			c := b
			c.Observations = slices.Clone(b.Observations)
			change(&c)
			expect(t, q, p, "ambiguous_snapshot", b, c, corrected)
			expect(t, q, p, "ambiguous_snapshot", corrected, c, b)
			expect(t, after, p, "reported", b, c, corrected)
			expect(t, after, p, "reported", corrected, c, b)
		})
	}
}

func TestReceiptBoundariesAndAuthority(t *testing.T) {
	q, p, b := receiptFixture()
	later := q.At.Add(time.Minute)
	late := b
	late.Run.EndedAt = &later
	late.Run.InputDigest = "digest-late"
	expect(t, q, p, "not_observed", late)
	expect(t, q, p, "reported", b, late)
	q.KnownAt = later
	expect(t, q, p, "ambiguous_snapshot", late, b)
	late.Observations = slices.Clone(b.Observations)
	late.Observations[0].ObservedAt = &later
	expect(t, q, p, "snapshot_after_cutoff", late)
	late.Run.StartedAt = &later
	expect(t, q, p, "reported", late, b)
	partial := b
	partial.Run.Mode = "incremental"
	expect(t, q, p, "incomplete_snapshot", partial)
	stale := q
	stale.At = q.At.Add(q.MaxAge)
	stale.KnownAt = stale.At
	expect(t, stale, p, "reported", b)
	stale.At = stale.At.Add(time.Nanosecond)
	stale.KnownAt = stale.At
	expect(t, stale, p, "stale_snapshot", b)
	other := b
	other.Run.Scope.Environment = "other"
	other.Run.InputDigest = "unrelated"
	expect(t, q, p, "reported", other, b)
	other.Run.Scope, other.Run.Region = q.Scope, "other"
	expect(t, q, p, "not_observed", other)
	other.Run.Region, other.Run.TenantID = q.Region, "other"
	expect(t, q, p, "not_observed", other)
	wrongPolicy := p
	wrongPolicy.TenantID = "another"
	if _, err := read(q, wrongPolicy, b); err == nil {
		t.Error("accepted a different tenant's authority")
	}
	p.Sources[0].AuthorityRef = ""
	expect(t, q, p, "authority_unregistered", b)
	p.Sources[0].AuthorityRef = "team-a"
	second := p.Sources[0]
	second.ID = "second"
	p.Sources = append(p.Sources, second)
	expect(t, q, p, "ambiguous_source", b)
	p.Sources = nil
	expect(t, q, p, "not_registered", b)
	if Independent([]Coverage{{AuthorityRef: "team-a"}, {AuthorityRef: "TEAM-A"}}) {
		t.Fatal("authority aliased by case")
	}
}
