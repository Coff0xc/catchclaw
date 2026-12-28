package livefeed

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
	bolt "go.etcd.io/bbolt"
)

func correlationFixture(t *testing.T) (*billingFlow, crossplatform.MappingSet, crossplatform.Query) {
	t.Helper()
	f := billingBlueprint(t)
	b := f.req.Scope
	b.Connector = "other"
	for i, src := range f.cfg.Policy.Sources {
		next := src.ID + "-b"
		body := maps.Clone(f.feeds[src.ID])
		body["source_id"], body["scope"] = next, b
		f.feeds[next] = body
		src.ID, src.Scope = next, b
		grant := f.cfg.Grants[i]
		grant.SourceID, grant.TokenSHA256 = next, digest(token(next))
		f.cfg.Policy.Sources = append(f.cfg.Policy.Sources, src)
		f.cfg.Grants = append(f.cfg.Grants, grant)
	}
	f.restart(t)
	for _, src := range f.cfg.Policy.Sources {
		f.send(t, src.ID, 1, 201, "accepted")
	}
	set := crossplatform.MappingSet{Schema: crossplatform.MappingSchema, TenantID: f.req.TenantID, Region: f.req.Region, RootTaskID: "enterprise-root"}
	for i, scope := range []ingest.Scope{f.req.Scope, b} {
		suffix := ""
		if i == 1 {
			suffix = "-b"
		}
		endpoint := crossplatform.Endpoint{Scope: scope, TaskSourceID: "tasks" + suffix, InvocationSourceID: "calls" + suffix, OutcomeSourceID: "ledger" + suffix}
		set.Required = append(set.Required, endpoint)
		set.Mappings = append(set.Mappings, crossplatform.Mapping{Endpoint: endpoint, NativeTaskID: f.req.TaskID,
			ProofRef: "mapping" + suffix, Revision: 1, ValidFrom: f.now.Add(-10 * time.Minute), ValidUntil: f.now.Add(time.Hour), KnownAt: f.now.Add(-time.Minute)})
	}
	q := crossplatform.Query{TenantID: f.req.TenantID, Region: f.req.Region, RootTaskID: set.RootTaskID, At: f.now, KnownAt: f.now}
	return f, set, q
}

// Independent, unbounded oracle reads original receipts. The same domain
// evaluator is used by both modes, without consulting any durable index.
func fullCorrelationReplay(t *testing.T, f *billingFlow, set crossplatform.MappingSet, q crossplatform.Query) crossplatform.Report {
	t.Helper()
	var report crossplatform.Report
	err := f.s.db.View(func(tx *bolt.Tx) error {
		m, err := load(tx, f.s.reg, f.now)
		if err != nil {
			return err
		}
		policy := f.s.reg.policy
		heads := m.metadata(policy, f.now)
		report, err = crossplatform.EvaluateProjected(heads, policy, set, q, true, func(source ingest.Source, role string, mapping crossplatform.MappingState, q crossplatform.Query) (crossplatform.ProjectedSource, error) {
			p := crossplatform.ProjectedSource{PrefixComplete: true}
			for seq := uint64(1); seq <= m.Sources[source.ID].Sequence; seq++ {
				r, err := readRecord(tx, source.ID, seq)
				if err != nil {
					return p, err
				}
				if r.ReceivedAt.After(q.KnownAt) {
					p.NextReceivedAt = r.ReceivedAt
					break
				}
				received, err := r.received(tx)
				if err != nil {
					return p, err
				}
				complete, sampled, invalid := crossplatform.ReceiptQuality(received)
				p.VisibleBatches++
				p.LastReceivedAt = r.ReceivedAt
				p.PrefixComplete = p.PrefixComplete && complete
				p.Sampled = p.Sampled || sampled
				p.InvalidObservation = p.InvalidObservation || invalid
				if mapping.Status != "current" {
					continue
				}
				for n, o := range received.Batch.Observations {
					if o.ObservedAt == nil || o.ObservedAt.Before(mapping.Current.ValidFrom) || o.ObservedAt.After(q.At) {
						continue
					}
					p.Rows = append(p.Rows, crossplatform.ProjectedObservation{Observation: o, Ordinal: uint32(n), Citation: crossplatform.Citation{
						Scope: o.Scope, SourceID: source.ID, Sequence: r.Sequence, SourceRunRef: r.RunID, ObservationRef: o.ID, Revision: o.Revision,
						At: o.ObservedAt.UTC(), KnownAt: r.ReceivedAt}})
				}
			}
			return p, nil
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestDurableCorrelationBeyondSnapshotAndLateConflict(t *testing.T) {
	f, set, q := correlationFixture(t)
	raw := view(t, f.s, 0)
	want, err := crossplatform.Evaluate(raw, f.cfg.Policy, set, q)
	if err != nil || !raw.Complete || want.Decision != "linked" {
		t.Fatalf("fixture did not link %+v %v", want, err)
	}
	review := func(q crossplatform.Query) (crossplatform.Report, CorrelationProgress) {
		t.Helper()
		report, heads, stats, err := f.s.EvaluateCorrelation(t.Context(), set, q, f.consumer)
		if err != nil || heads.Complete || len(heads.Batches) != 0 || heads.Generation != report.Generation {
			t.Fatalf("correlation evaluation %+v, %+v, %v", report, stats, err)
		}
		return report, stats
	}
	got, stats := review(q)
	if !reflect.DeepEqual(got, want) || stats.AppliedBatches != 6 || !stats.IndexReady {
		t.Fatalf("durable evaluator differs from existing raw snapshot: %+v vs %+v, stats %+v", got, want, stats)
	}
	if page, err := f.s.AssetPage(t.Context(), f.req.Scope, AssetQuery{}); err != nil || !page.IndexReady {
		t.Fatal(err)
	}
	_, work := f.check(t, preflight.Allow, "authorization_verified")
	if work.Applied != 7 {
		t.Fatalf("unexpected preflight state %+v", work)
	}
	_, stats = review(q)
	if stats.AppliedBatches != 0 || stats.CheckpointedBatches != 6 {
		t.Fatal("other index invalidated correlation progress")
	}
	f.appendN(t, "calls", 300, nil)
	if snap := view(t, f.s, 0); snap.Complete || len(snap.Batches) != MaxSnapshotBatches {
		t.Fatal("long fixture did not exceed raw extraction limit")
	}
	pending, stats := review(q)
	if pending.Decision != "pending" || stats.IndexReady || stats.AppliedBatches != 128 || stats.PendingBatches != 172 ||
		len(pending.Tasks) != 0 || len(pending.Citations) != 0 {
		t.Fatalf("incomplete projection attributed evidence %+v %+v", pending, stats)
	}
	f.restart(t)
	_, stats = review(q)
	if stats.AppliedBatches != 128 || stats.PendingBatches != 44 {
		t.Fatalf("restart failed to resume %+v", stats)
	}
	linked, stats := review(q)
	if !stats.IndexReady || stats.AppliedBatches != 44 || stats.PendingBatches != 0 || linked.Decision != "linked" ||
		!reflect.DeepEqual(linked, fullCorrelationReplay(t, f, set, q)) {
		t.Fatalf("long indexed view differs from full replay %+v %+v", linked, stats)
	}
	if len(linked.Citations) != len(want.Citations) || linked.Counts != want.Counts {
		t.Fatal("duplicate receipts changed link evidence")
	}
	if _, stats := review(q); stats.AppliedBatches != 0 {
		t.Fatal("warm correlation repeated receipt advancement")
	}
	// A gap holds the conclusion while retaining observed, authorized facts.
	f.send(t, "ledger-b", 3, 409, "sequence_gap")
	gap, _ := review(q)
	if gap.Decision != "pending" || !slices.Contains(gap.Reasons, "source_gap") || gap.Counts.Outcomes != 2 ||
		!reflect.DeepEqual(gap, fullCorrelationReplay(t, f, set, q)) {
		t.Fatalf("gap semantics changed %+v", gap)
	}
	f.send(t, "ledger-b", 2, 201, "accepted")
	f.send(t, "ledger-b", 3, 201, "accepted")
	restored, stats := review(q)
	if restored.Decision != "linked" || stats.AppliedBatches != 2 {
		t.Fatalf("gap catch-up failed %+v %+v", restored, stats)
	}
	// A changed revision of the same external event is late knowledge.
	f.now = f.now.Add(time.Second)
	calls := f.feeds["calls-b"]
	original := calls["records"].([]item)
	changed := maps.Clone(original[1])
	changed["actor_ref"] = "different-actor"
	calls["records"] = []item{changed}
	calls["source_revision"] = "late-revision"
	f.send(t, "calls-b", 2, 201, "accepted")
	historical, stats := review(q)
	if historical.Decision != "linked" || stats.AppliedBatches != 1 || !reflect.DeepEqual(historical, fullCorrelationReplay(t, f, set, q)) {
		t.Fatalf("late evidence contaminated earlier knowledge %+v", historical)
	}
	q.KnownAt = f.now
	late, _ := review(q)
	if late.Decision != "pending" || !slices.Contains(late.Reasons, "event_conflict") || !reflect.DeepEqual(late, fullCorrelationReplay(t, f, set, q)) {
		t.Fatalf("late conflict omitted %+v", late)
	}
	i := slices.IndexFunc(f.cfg.Grants, func(g Grant) bool { return g.SourceID == "ledger-b" })
	f.cfg.Grants[i].Generation++
	f.cfg.Grants[i].Revoked = true
	if err := f.s.Reload(f.cfg); err != nil {
		t.Fatal(err)
	}
	revoked, _ := review(q)
	if !slices.Contains(revoked.Reasons, "source_inactive") || slices.ContainsFunc(revoked.Citations, func(c crossplatform.Citation) bool { return c.SourceID == "ledger-b" }) ||
		!reflect.DeepEqual(revoked, fullCorrelationReplay(t, f, set, q)) {
		t.Fatalf("revoked source disclosed %+v", revoked)
	}
	if err := f.s.db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte("legacy-correlation-writer"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, stats = review(q)
	if stats.IndexReady || stats.AppliedBatches != 128 {
		t.Fatal("unaware writer retained unverified projection")
	}
	for !stats.IndexReady {
		_, stats = review(q)
	}
	got, stats = review(q)
	if stats.AppliedBatches != 0 || !reflect.DeepEqual(got, fullCorrelationReplay(t, f, set, q)) {
		t.Fatal("rebuilt projection differs from replay")
	}
	if _, _, _, err := f.s.EvaluateCorrelation(t.Context(), set, q, f.now); !errors.Is(err, errExpired) {
		t.Fatalf("expired consumer read evidence %v", err)
	}
	invalid := q
	invalid.RootTaskID = "different"
	if _, _, _, err := f.s.EvaluateCorrelation(t.Context(), set, invalid, f.consumer); !errors.Is(err, ErrCorrelationQuery) {
		t.Fatalf("unexpected invalid query result %v", err)
	}
}

func TestDurablePendingOutcomeEvidenceMatchesRawReplay(t *testing.T) {
	f, set, q := correlationFixture(t)
	ledger := f.feeds["ledger-b"]
	row := maps.Clone(ledger["records"].([]item)[0])
	row["event_id"], row["transaction_id"], row["status"] = "pending-receipt", "pending-transfer", "pending"
	ledger["records"], ledger["source_revision"] = []item{row}, "pending-v2"
	f.now = f.now.Add(time.Second)
	f.send(t, "ledger-b", 2, 201, "accepted")
	q.KnownAt = f.now
	check := func() crossplatform.Report {
		t.Helper()
		got, _, _, err := f.s.EvaluateCorrelation(t.Context(), set, q, f.consumer)
		if err != nil {
			t.Fatal(err)
		}
		want, err := crossplatform.Evaluate(view(t, f.s, 0), f.cfg.Policy, set, q)
		if err != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(got, fullCorrelationReplay(t, f, set, q)) {
			t.Fatal("durable pending evidence differs from independent replay", err)
		}
		return got
	}
	first := check()
	if first.Decision != "pending" || len(first.PendingOutcomes) != 1 || first.PendingOutcomes[0].TransactionID != "pending-transfer" ||
		first.PendingOutcomes[0].Scope.Connector != "other" || first.Counts.Outcomes != 2 || first.Counts.BusinessEffects != 2 {
		t.Fatal("new pending receipt was lost or treated as a terminal effect")
	}
	f.restart(t)
	if got := check(); !reflect.DeepEqual(got, first) {
		t.Fatal("pending evidence changed on restart")
	}
	row["event_id"], row["status"] = "terminal-receipt", "settled"
	ledger["source_revision"] = "terminal-v3"
	f.now = f.now.Add(time.Second)
	f.send(t, "ledger-b", 3, 201, "accepted")
	if got := check(); !reflect.DeepEqual(got.PendingOutcomes, first.PendingOutcomes) || got.Counts != first.Counts || got.Decision != first.Decision {
		t.Fatal("later terminal receipt changed historical pending evidence")
	}
	q.KnownAt = f.now
	if got := check(); len(got.PendingOutcomes) != 0 || got.Counts.Outcomes != 3 || got.Counts.BusinessEffects != 3 {
		t.Fatal("pending evidence did not yield to terminal receipt")
	}
}

func TestCorrelationQueryBudgetCannotClaimLink(t *testing.T) {
	f, set, q := correlationFixture(t)
	_, heads, _, err := f.s.EvaluateCorrelation(t.Context(), set, q, f.consumer)
	if err != nil {
		t.Fatal(err)
	}
	err = f.s.db.View(func(tx *bolt.Tx) error {
		m, err := load(tx, f.s.reg, f.now)
		if err != nil {
			return err
		}
		report, err := crossplatform.EvaluateProjected(heads, f.cfg.Policy, set, q, true, func(source ingest.Source, role string, mapping crossplatform.MappingState, q crossplatform.Query) (crossplatform.ProjectedSource, error) {
			index, err := openCorrelationIndex(tx, m, source.ID)
			if err != nil {
				return crossplatform.ProjectedSource{}, err
			}
			point, err := index.load(m.Sources[source.ID])
			if err != nil {
				return crossplatform.ProjectedSource{}, err
			}
			p, err := index.prefix(q.KnownAt, point)
			if err != nil {
				return p, err
			}
			err = index.readRows(t.Context(), source, mapping, q, &p, &correlationBudget{records: 0, bytes: 0})
			return p, err
		})
		if err != nil || report.Decision != "pending" || !slices.Contains(report.Reasons, "projection_budget") || len(report.Citations) != 0 || len(report.Tasks) != 0 {
			t.Fatalf("exhausted query budget claimed a link %+v %v", report, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCorrelationConsumerExpiryRollsBackSegment(t *testing.T) {
	f, set, q := correlationFixture(t)
	calls := 0
	f.s.clock = func() time.Time {
		calls++
		if calls <= 2 {
			return f.now
		}
		return f.consumer
	}
	if _, _, _, err := f.s.EvaluateCorrelation(t.Context(), set, q, f.consumer); !errors.Is(err, errExpired) {
		t.Fatalf("expired correlation committed: %v", err)
	}
	f.restart(t)
	report, _, stats, err := f.s.EvaluateCorrelation(t.Context(), set, q, f.consumer)
	if err != nil || report.Decision != "linked" || stats.AppliedBatches != 6 || !stats.IndexReady {
		t.Fatalf("expired segment retained partial state %+v %+v %v", report, stats, err)
	}
}
