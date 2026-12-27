package livefeed

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

func TestBackgroundAssetIndexFairRecoveryAndReplay(t *testing.T) {
	now := fixed
	c := fixture(now)
	scope := c.Policy.Sources[0].Scope
	for i := range c.Policy.Sources {
		c.Policy.Sources[i].Schema = ingest.AssetInventorySchema
		c.Policy.Sources[i].Scope = scope
		c.Policy.Sources[i].AuthorityRef = "fixture-" + c.Policy.Sources[i].ID
	}
	other := ingest.Scope{Environment: scope.Environment, Connector: "other"}
	c.Policy.Sources = append(c.Policy.Sources, ingest.Source{ID: "other", Schema: ingest.AssetInventorySchema, Scope: other, AuthorityRef: "fixture-other"})
	c.Grants = append(c.Grants, Grant{SourceID: "other", Generation: 1, NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), TokenSHA256: digest(token("other"))})
	path := filepath.Join(t.TempDir(), "asset-background.db")
	s := openTest(t, path, c, func() time.Time { return now })
	send := func(id string, seq int, record item) {
		t.Helper()
		wire := inventoryWire(t, c, id, seq, "v1", now, record)
		invoke(t, s, request(id, seq, wire), 201, "accepted")
	}
	for seq := 1; seq <= 271; seq++ {
		id := fmt.Sprintf("alpha-%d", seq)
		send("alpha", seq, assetItem(id, id, "release", fixed.Add(-time.Minute)))
	}
	for seq := 1; seq <= 129; seq++ {
		id := fmt.Sprintf("beta-%d", seq)
		send("beta", seq, assetItem(id, id, "release", fixed.Add(-time.Minute)))
	}
	send("other", 1, assetItem("other", "unrelated", "release", fixed.Add(-time.Minute)))
	progress := func(wantThrough, wantPending uint64, wantBlocked int) AssetIndexProgress {
		t.Helper()
		got, err := s.AssetIndexProgress(t.Context(), []ingest.Scope{scope})
		if err != nil || len(got) != 1 {
			t.Fatalf("asset progress unavailable %v", err)
		}
		p := got[0]
		if p.Scope != scope || p.ThroughBatches != wantThrough || p.PendingBatches != wantPending ||
			p.AppliedBatches != 0 || p.BlockedSources != wantBlocked || p.RelevantSources != 2 ||
			p.IndexReady != (wantPending == 0) || p.Complete != (wantPending == 0 && wantBlocked == 0) ||
			p.ClassificationRuleDigest != assetgraph.ClassificationRuleDigest() {
			t.Fatalf("asset progress %+v, expected through %d pending %d blocked %d", p, wantThrough, wantPending, wantBlocked)
		}
		return p
	}
	points := func(alpha, beta uint64) {
		t.Helper()
		if err := s.db.View(func(tx *bolt.Tx) error {
			m, err := load(tx, s.reg, now)
			if err != nil {
				return err
			}
			index, err := openAssetIndex(tx, m, scope)
			if err != nil {
				return err
			}
			state, err := index.load()
			if err != nil {
				return err
			}
			if state.Points["alpha"].Sequence != alpha || state.Points["beta"].Sequence != beta {
				t.Fatalf("unexpected independent source checkpoints %+v", state.Points)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	advance := func(wantApplied, wantThrough, wantPending uint64) {
		t.Helper()
		p, err := s.AdvanceAssetIndex(t.Context(), scope)
		if err != nil || p.AppliedBatches != wantApplied || p.ThroughBatches != wantThrough ||
			p.PendingBatches != wantPending || p.AppliedBatches > assetIndexBatchLimit {
			t.Fatalf("unexpected bounded advancement %+v %v", p, err)
		}
	}
	progress(0, 400, 0)
	progress(0, 400, 0) // the metrics path cannot warm the index
	if got, err := s.AssetIndexProgress(t.Context(), []ingest.Scope{other}); err != nil || len(got) != 1 || got[0].PendingBatches != 1 {
		t.Fatalf("unrelated scope checkpoint leaked %v %v", got, err)
	}
	if _, err := s.AssetIndexProgress(t.Context(), []ingest.Scope{scope, scope}); err == nil {
		t.Fatal("duplicated scopes accepted")
	}
	advance(128, 128, 272)
	points(128, 0)
	progress(128, 272, 0)
	// Pausing the scheduler and reopening the exact database preserves its
	// positions. No page query has been issued at this point.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path, c, func() time.Time { return now })
	progress(128, 272, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.AdvanceAssetIndex(ctx, scope); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled worker %v", err)
	}
	progress(128, 272, 0)
	advance(128, 256, 144)
	points(128, 128)
	advance(128, 384, 16)
	points(256, 128)
	advance(16, 400, 0)
	points(271, 129)
	advance(0, 400, 0)
	p := progress(400, 0, 0)
	if p.OldestActiveReceiptAt == nil || !p.OldestActiveReceiptAt.Equal(now) {
		t.Fatal("missing receipt freshness")
	}
	collect := func() []assetgraph.Asset {
		t.Helper()
		var all []assetgraph.Asset
		q := AssetQuery{Limit: MaxAssetPageLimit, At: now, KnownAt: now}
		for range 20 {
			page, err := s.AssetPage(t.Context(), scope, q)
			if err != nil || !page.IndexReady || page.PendingBatches != 0 || page.QueryBudgetExceeded {
				t.Fatalf("background index not ready for a new query %+v %v", page, err)
			}
			all = append(all, page.Assets...)
			if page.NextAfter == "" {
				return all
			}
			q.AfterID, q.Generation = page.NextAfter, page.Generation
		}
		t.Fatal("pagination incomplete")
		return nil
	}
	all := collect()
	if len(all) != 400 || !reflect.DeepEqual(all, replayAssets(t, s, scope, now, now)) {
		t.Fatal("background projection differs from full replay")
	}

	// A new accepted batch repeating an old observation shares the same
	// checkpoint whether the background worker or a page wins the writer.
	now = now.Add(time.Second)
	send("alpha", 272, assetItem("alpha-1", "alpha-1", "release", fixed.Add(-time.Minute)))
	type outcome struct {
		err     error
		applied uint64
	}
	results := make(chan outcome, 2)
	go func() {
		p, err := s.AdvanceAssetIndex(t.Context(), scope)
		results <- outcome{err, p.AppliedBatches}
	}()
	go func() {
		page, err := s.AssetPage(t.Context(), scope, AssetQuery{Limit: 1})
		if err == nil && !page.IndexReady {
			err = errors.New("one-receipt catch-up did not finish")
		}
		results <- outcome{err, 0}
	}()
	var applied uint64
	for range 2 {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		applied += r.applied
	}
	if applied > 1 {
		t.Fatal("competing worker repeated committed work")
	}
	progress(401, 0, 0)
	if got := collect(); !reflect.DeepEqual(got, all) {
		t.Fatal("duplicate observation changed projected witness")
	}
	advance(0, 401, 0)
	// A revoked producer contributes no positions to scoped telemetry and
	// cannot be indexed or disclosed. Other producers continue normally.
	c.Grants[1].Generation++
	c.Grants[1].Revoked = true
	if err := s.Reload(c); err != nil {
		t.Fatal(err)
	}
	progress(272, 0, 1)
	now = now.Add(time.Second)
	send("alpha", 273, assetItem("tail", "tail", "release", fixed))
	advance(1, 273, 0)
	progress(273, 0, 1)
	got := collect()
	if len(got) != 272 || slices.ContainsFunc(got, func(a assetgraph.Asset) bool { return a.SourceID != "alpha" }) ||
		!reflect.DeepEqual(got, replayAssets(t, s, scope, now, now)) {
		t.Fatal("revoked inventory disclosed or active source failed to continue")
	}
	// The separate scope remained cold and can be explicitly selected.
	p, err := s.AdvanceAssetIndex(t.Context(), other)
	if err != nil || !p.Complete || p.AppliedBatches != 1 || p.ThroughBatches != 1 {
		t.Fatalf("other scope progress %+v %v", p, err)
	}
}

func TestBackgroundAssetIndexExpirationRollsBackSegment(t *testing.T) {
	now := fixed
	c := fixture(now)
	scope := c.Policy.Sources[0].Scope
	c.Grants[0].ExpiresAt = now.Add(time.Second)
	path := filepath.Join(t.TempDir(), "asset-expiry.db")
	s := openTest(t, path, c, func() time.Time { return now })
	invoke(t, s, request("alpha", 1, body("alpha", 1)), 201, "accepted")
	calls := 0
	s.clock = func() time.Time {
		calls++
		if calls <= 2 {
			return now
		}
		return c.Grants[0].ExpiresAt
	}
	if _, err := s.AdvanceAssetIndex(t.Context(), scope); !errors.Is(err, ErrAssetViewChanged) {
		t.Fatalf("expiration did not roll back advancement %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path, c, func() time.Time { return now })
	p, err := s.AssetIndexProgress(t.Context(), []ingest.Scope{scope})
	if err != nil || len(p) != 1 || p[0].ThroughBatches != 0 || p[0].PendingBatches != 1 {
		t.Fatalf("uncommitted checkpoint retained %+v %v", p, err)
	}
	result, err := s.AdvanceAssetIndex(t.Context(), scope)
	if err != nil || result.AppliedBatches != 1 || !result.Complete {
		t.Fatalf("valid resumed index %+v %v", result, err)
	}
	now = c.Grants[0].ExpiresAt
	result, err = s.AdvanceAssetIndex(t.Context(), scope)
	if err != nil || result.AppliedBatches != 0 || result.ThroughBatches != 0 || result.BlockedSources != 1 || result.Complete ||
		result.OldestActiveReceiptAt != nil {
		t.Fatalf("expired grant disclosed progress %+v %v", result, err)
	}
}
