package livefeed

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
	bolt "go.etcd.io/bbolt"
)

func inventoryWire(t *testing.T, c Config, source string, seq int, revision string, now time.Time, records ...item) string {
	t.Helper()
	var registration ingest.Source
	for _, src := range c.Policy.Sources {
		if src.ID == source {
			registration = src
		}
	}
	if registration.ID == "" {
		t.Fatal("missing test source")
	}
	raw, err := json.Marshal(item{
		"schema": registration.Schema, "tenant_id": c.Policy.TenantID, "region": c.Policy.Region,
		"source_id": source, "scope": registration.Scope, "data_class": "synthetic", "batch_id": fmt.Sprintf("%s-%d", source, seq),
		"source_revision": revision, "mode": "delta", "started_at": now.Add(-time.Minute), "ended_at": now,
		"page": ingest.Page{Number: 1, Total: 1}, "records": records,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func assetItem(event, native, version string, observed time.Time) item {
	return item{"event_id": event, "native_id": native, "kind": "agent", "classification": "ai", "lifecycle": "active", "version": version,
		"observed_at": observed}
}

// Independent oracle reads every original receipt, filtering by the two
// timestamps and selecting the latest effective observation. It does not use
// the asset-index keys, checkpoints, or its query selection implementation.
func replayAssets(t *testing.T, s *Store, scope ingest.Scope, effective, known time.Time) []assetgraph.Asset {
	t.Helper()
	type candidate struct {
		asset      assetgraph.Asset
		generation uint64
	}
	selected := map[string]candidate{}
	seen := map[string]bool{}
	err := s.db.View(func(tx *bolt.Tx) error {
		m, err := load(tx, s.reg, s.last)
		if err != nil {
			return err
		}
		for _, source := range s.reg.policy.Sources {
			p := m.Sources[source.ID]
			if source.Scope != scope || !inventorySource(source) || !p.active(s.last) || p.GapThrough > p.Sequence {
				continue
			}
			for seq := uint64(1); seq <= p.Sequence; seq++ {
				r, err := readRecord(tx, source.ID, seq)
				if err != nil {
					return err
				}
				received, err := r.received(tx)
				if err != nil {
					return err
				}
				assets, err := assetgraph.ProjectBatch(received.Batch)
				if err != nil {
					return err
				}
				for _, asset := range assets {
					if seen[asset.ObservationID] {
						continue
					}
					seen[asset.ObservationID] = true
					if asset.ReceivedAt.After(known) || asset.ObservedAt.After(effective) {
						continue
					}
					previous, exists := selected[asset.AssetID]
					old := previous.asset
					newer := asset.ObservedAt.After(old.ObservedAt) || asset.ObservedAt.Equal(old.ObservedAt) &&
						(asset.ReceivedAt.After(old.ReceivedAt) || asset.ReceivedAt.Equal(old.ReceivedAt) &&
							(r.Generation > previous.generation || r.Generation == previous.generation && asset.ObservationID > old.ObservationID))
					if !exists || newer {
						selected[asset.AssetID] = candidate{asset, r.Generation}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	out := make([]assetgraph.Asset, 0, len(selected))
	for _, c := range selected {
		out = append(out, c.asset)
	}
	slices.SortFunc(out, func(a, b assetgraph.Asset) int { return strings.Compare(a.AssetID, b.AssetID) })
	return out
}

func TestAssetIndexBitemporalRecoveryAndSourceIsolation(t *testing.T) {
	now := fixed
	c := fixture(now)
	scope := c.Policy.Sources[0].Scope
	c.Policy.Sources[0].Schema = ingest.AssetInventorySchema
	c.Policy.Sources[0].AuthorityRef = "fixture-owner"
	c.Policy.Sources[1].Scope = scope
	other := ingest.Scope{Environment: scope.Environment, Connector: "gamma"}
	c.Policy.Sources = append(c.Policy.Sources, ingest.Source{ID: "gamma", Schema: ingest.AssetInventorySchema, Scope: other, AuthorityRef: "gamma-owner"})
	c.Grants = append(c.Grants, Grant{SourceID: "gamma", Generation: 1, NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), TokenSHA256: digest(token("gamma"))})
	path := filepath.Join(t.TempDir(), "assets.db")
	s := openTest(t, path, c, func() time.Time { return now })
	send := func(source string, seq int, revision string, status int, code string, records ...item) {
		t.Helper()
		wire := inventoryWire(t, c, source, seq, revision, now, records...)
		invoke(t, s, request(source, seq, wire), status, code)
	}
	v1 := assetItem("v1", "d-1", "v1", fixed.Add(-5*time.Minute))
	send("alpha", 1, "r1", 201, "accepted", v1)
	legacy := item{"event_id": "legacy-1", "observed_at": fixed.Add(-5 * time.Minute), "deployment_id": "d-1", "asset_ref": "agent:sample"}
	send("beta", 1, "legacy", 201, "accepted", legacy)
	send("gamma", 1, "other", 201, "accepted", assetItem("other", "d-1", "other", fixed.Add(-time.Minute)))
	now = fixed.Add(time.Minute)
	send("alpha", 2, "r3", 201, "accepted", assetItem("v3", "d-1", "v3", fixed.Add(-2*time.Minute)))
	now = fixed.Add(2 * time.Minute)
	send("alpha", 3, "r2", 201, "accepted", assetItem("v2", "d-1", "v2", fixed.Add(-3*time.Minute)))
	send("alpha", 4, "r1", 201, "accepted", v1)
	// Replayed source sequence does not create a second receipt.
	send("alpha", 4, "r1", 200, "replayed", v1)
	for seq := 5; seq <= 274; seq++ {
		value := fmt.Sprintf("asset-%d", seq)
		send("alpha", seq, "assets", 201, "accepted", assetItem(value, value, "release", fixed.Add(-time.Minute)))
	}
	if raw := view(t, s, 0); raw.Complete || len(raw.Batches) != MaxSnapshotBatches {
		t.Fatal("fixture did not exceed old snapshot bound")
	}
	query := AssetQuery{Limit: 23, At: now, KnownAt: now}
	for _, invalid := range []AssetQuery{{Limit: MaxAssetPageLimit + 1}, {Limit: -1}, {AfterID: "bad"}, {At: now.Add(time.Second)}, {KnownAt: now.Add(time.Second)}} {
		if _, err := s.AssetPage(t.Context(), scope, invalid); !errors.Is(err, ErrAssetQuery) {
			t.Fatalf("invalid query accepted: %+v %v", invalid, err)
		}
	}
	first, err := s.AssetPage(t.Context(), scope, query)
	if err != nil || first.IndexReady || first.Complete || first.PendingBatches != 147 || len(first.Assets) != 0 {
		t.Fatalf("unbounded or partial asset index result: %+v %v", first, err)
	}
	query.Generation = first.Generation
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path, c, func() time.Time { return now })
	second, err := s.AssetPage(t.Context(), scope, query)
	if err != nil || second.IndexReady || second.PendingBatches != 19 || len(second.Assets) != 0 {
		t.Fatalf("resume %+v %v", second, err)
	}
	ready, err := s.AssetPage(t.Context(), scope, query)
	if err != nil || !ready.IndexReady || !ready.Complete || ready.PendingBatches != 0 || len(ready.Assets) != 23 || ready.NextAfter == "" {
		t.Fatalf("page %+v %v", ready, err)
	}
	collect := func(q AssetQuery) []assetgraph.Asset {
		t.Helper()
		result := []assetgraph.Asset{}
		for range 100 {
			page, err := s.AssetPage(t.Context(), scope, q)
			if err != nil || !page.IndexReady || page.QueryBudgetExceeded {
				t.Fatalf("assets unavailable: %+v %v", page, err)
			}
			result = append(result, page.Assets...)
			if page.NextAfter == "" {
				return result
			}
			q.AfterID, q.At, q.KnownAt, q.Generation = page.NextAfter, page.At, page.KnownAt, page.Generation
		}
		t.Fatal("pagination did not terminate")
		return nil
	}
	all := collect(query)
	if len(all) != 272 || !reflect.DeepEqual(all, replayAssets(t, s, scope, query.At, query.KnownAt)) {
		t.Fatalf("asset index differs from complete replay: got %d", len(all))
	}
	if count := len(slices.DeleteFunc(slices.Clone(all), func(a assetgraph.Asset) bool { return a.NativeID != "d-1" })); count != 2 {
		t.Fatal("source-local asset identity merged matching names")
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		m, err := load(tx, s.reg, now)
		if err != nil {
			return err
		}
		index, err := openAssetIndex(tx, m, scope)
		if err != nil {
			return err
		}
		a := all[0]
		history := index.bucket.Bucket(assetRows).Bucket([]byte(a.SourceID)).Bucket([]byte(a.AssetID)).Bucket(assetVersions)
		budget := 0
		got, _, known, err := versionAt(t.Context(), history, a.AssetID, a.SourceID, c.Policy, &ready, &budget)
		if err != nil || known || got.AssetID != "" {
			t.Fatal("exhausted historical search returned an asset", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	effective := fixed.Add(-150 * time.Second)
	beforeLate := AssetQuery{At: effective, KnownAt: fixed.Add(time.Minute), Limit: 1}
	afterLate := AssetQuery{At: effective, KnownAt: now, Limit: 1}
	for _, q := range []AssetQuery{beforeLate, afterLate} {
		got := collect(q)
		if !reflect.DeepEqual(got, replayAssets(t, s, scope, q.At, q.KnownAt)) {
			t.Fatal("historical cutoffs differ from replay")
		}
		alpha := slices.IndexFunc(got, func(a assetgraph.Asset) bool { return a.SourceID == "alpha" })
		want := "v2"
		if q.KnownAt.Equal(beforeLate.KnownAt) {
			want = "v1"
		}
		if alpha < 0 || got[alpha].Version != want {
			t.Fatalf("late effective observation did not respect known cutoff: %+v", got)
		}
		if want == "v1" && !got[alpha].ReceivedAt.Equal(fixed) {
			t.Fatal("repeated export changed first receipt")
		}
	}
	earliest, err := s.AssetPage(t.Context(), scope, AssetQuery{At: fixed, KnownAt: fixed.Add(-time.Second)})
	if err != nil || earliest.Complete || len(earliest.Assets) != 0 {
		t.Fatal("missing historical coverage was represented as known", err)
	}
	// A gap blocks that source's existing inventory without leaking its IDs
	// into the page or continuation.
	send("alpha", 276, "gap", 409, "sequence_gap", assetItem("gap", "gap", "r", fixed))
	query.AfterID = ready.NextAfter
	if _, err := s.AssetPage(t.Context(), scope, query); !errors.Is(err, ErrAssetViewChanged) {
		t.Fatalf("stale generation accepted: %v", err)
	}
	gap, err := s.AssetPage(t.Context(), scope, AssetQuery{Limit: 1})
	if err != nil || gap.Complete || len(gap.Assets) != 1 || gap.Assets[0].SourceID != "beta" || gap.NextAfter != "" {
		t.Fatalf("gap source leaked %+v %v", gap, err)
	}
	send("alpha", 275, "gap", 201, "accepted", assetItem("gap-1", "gap-one", "r", fixed))
	send("alpha", 276, "gap", 201, "accepted", assetItem("gap-2", "gap-two", "r", fixed))
	// An old writer or other unaware transaction invalidates the index.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte("unaware-writer"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := s.AssetPage(t.Context(), scope, AssetQuery{})
	if err != nil || rebuilt.IndexReady || rebuilt.PendingBatches != 149 || len(rebuilt.Assets) != 0 {
		t.Fatalf("legacy writer did not invalidate index: %+v %v", rebuilt, err)
	}
	for !rebuilt.IndexReady {
		rebuilt, err = s.AssetPage(t.Context(), scope, AssetQuery{})
		if err != nil {
			t.Fatal(err)
		}
	}
	latest := AssetQuery{At: now, KnownAt: now, Limit: 50}
	if got := collect(latest); !reflect.DeepEqual(got, replayAssets(t, s, scope, latest.At, latest.KnownAt)) {
		t.Fatal("rebuild differs from receipts")
	}
	c.Grants[1].Generation++
	c.Grants[1].Revoked = true
	if err := s.Reload(c); err != nil {
		t.Fatal(err)
	}
	revoked := collect(AssetQuery{})
	if len(revoked) != 273 || slices.ContainsFunc(revoked, func(a assetgraph.Asset) bool { return a.SourceID != "alpha" }) {
		t.Fatal("revoked source disclosed")
	}
	now = c.Grants[0].ExpiresAt
	expired, err := s.AssetPage(t.Context(), scope, latest)
	if err != nil || expired.Complete || len(expired.Assets) != 0 || expired.Sources[0].Active || expired.Sources[0].LastSequence != 0 {
		t.Fatalf("expired source disclosed %+v %v", expired, err)
	}
}

func TestAssetAndPreflightIndexesPreserveEachOther(t *testing.T) {
	f := billing(t)
	page, err := f.s.AssetPage(t.Context(), f.req.Scope, AssetQuery{})
	if err != nil || !page.Complete || len(page.Assets) != 1 || page.Sources[0].IndexedThrough != 1 {
		t.Fatalf("asset page %+v %v", page, err)
	}
	_, work := f.check(t, preflight.Allow, "authorization_verified")
	if work.Applied != 7 {
		t.Fatal("unexpected preflight cold state")
	}
	f.send(t, "directory", 2, 201, "accepted")
	_, work = f.check(t, preflight.Allow, "authorization_verified")
	if work.Applied != 1 {
		t.Fatal("preflight index was lost")
	}
	page, err = f.s.AssetPage(t.Context(), f.req.Scope, AssetQuery{})
	if err != nil || !page.Complete || page.Sources[0].IndexedThrough != 2 || len(page.Assets) != 1 {
		t.Fatalf("asset index was lost %+v %v", page, err)
	}
	_, work = f.check(t, preflight.Allow, "authorization_verified")
	if work.Applied != 0 || work.Reused != 8 {
		t.Fatalf("asset transaction invalidated preflight index %+v", work)
	}
}
