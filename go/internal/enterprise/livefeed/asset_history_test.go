package livefeed

import (
	"cmp"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// Read original receipts directly. This oracle has no derived asset keys or
// index cursor; it independently retains the first receipt of each observation.
func historyReference(t *testing.T, policy ingest.Policy, scope ingest.Scope, source, native string) AssetHistoryReference {
	t.Helper()
	id, err := assetgraph.AssetIdentity(policy.TenantID, policy.Region, scope, source, native)
	if err != nil {
		t.Fatal(err)
	}
	return AssetHistoryReference{Scope: scope, SourceID: source, AssetID: id}
}

func replayAssetHistory(t *testing.T, s *Store, ref AssetHistoryReference, at, known time.Time) []AssetHistoryVersion {
	t.Helper()
	seen := map[string]bool{}
	result := []AssetHistoryVersion{}
	err := s.db.View(func(tx *bolt.Tx) error {
		m, err := s.loadManifest(tx, s.reg, s.last)
		if err != nil {
			return err
		}
		source := m.Sources[ref.SourceID]
		for seq := uint64(1); seq <= source.Sequence; seq++ {
			r, err := readRecord(tx, ref.SourceID, seq)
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
			for _, a := range assets {
				if a.AssetID != ref.AssetID || a.Scope != ref.Scope || seen[a.ObservationID] {
					continue
				}
				seen[a.ObservationID] = true
				if a.ObservedAt.After(at) || a.ReceivedAt.After(known) {
					continue
				}
				result = append(result, AssetHistoryVersion{Asset: a, ReceiptSequence: strconv.FormatUint(seq, 10),
					ReceiptGeneration: strconv.FormatUint(r.Generation, 10)})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(result, func(a, b AssetHistoryVersion) int {
		ag, _ := strconv.ParseUint(a.ReceiptGeneration, 10, 64)
		bg, _ := strconv.ParseUint(b.ReceiptGeneration, 10, 64)
		return cmp.Or(b.ObservedAt.Compare(a.ObservedAt), b.ReceivedAt.Compare(a.ReceivedAt), cmp.Compare(bg, ag), cmp.Compare(b.ObservationID, a.ObservationID))
	})
	return result
}

func readHistoryPages(t *testing.T, s *Store, ref AssetHistoryReference, q AssetHistoryQuery) (AssetHistoryPage, []AssetHistoryVersion) {
	t.Helper()
	var first AssetHistoryPage
	all := []AssetHistoryVersion{}
	for range 1000 {
		page, err := s.AssetHistory(t.Context(), ref, q)
		if err != nil || page.QueryBudgetExceeded {
			t.Fatal("history page unavailable", err)
		}
		if !page.IndexReady {
			if len(page.Versions) != 0 || page.NextBefore != "" {
				t.Fatal("index catch-up disclosed history")
			}
			continue
		}
		if first.Schema == "" {
			first = page
		} else if page.Generation != first.Generation || !page.At.Equal(first.At) || !page.KnownAt.Equal(first.KnownAt) {
			t.Fatal("history continuation changed its view")
		}
		all = append(all, page.Versions...)
		if page.NextBefore == "" {
			return first, all
		}
		q.Before, q.Generation, q.At, q.KnownAt = page.NextBefore, page.Generation, page.At, page.KnownAt
	}
	t.Fatal("history progression did not terminate")
	return first, nil
}

func TestAssetHistoryExactIdentityCutoffsContinuationAndWithdrawal(t *testing.T) {
	now := fixed
	c := fixture(now)
	c.Policy.Sources[0].Schema, c.Policy.Sources[0].AuthorityRef = ingest.AssetInventorySchema, "alpha-owner"
	source := c.Policy.Sources[0]
	c.Policy.Sources[1].Schema, c.Policy.Sources[1].AuthorityRef, c.Policy.Sources[1].Scope = ingest.AssetInventorySchema, "beta-owner", source.Scope
	s := openTest(t, filepath.Join(t.TempDir(), "history.db"), c, func() time.Time { return now })
	send := func(source string, seq int, revision string, item item) {
		t.Helper()
		wire := inventoryWire(t, c, source, seq, revision, now, item)
		invoke(t, s, request(source, seq, wire), 201, "accepted")
	}
	v1 := assetItem("v1", "shared-name", "v1", fixed.Add(-5*time.Minute))
	send("alpha", 1, "r1", v1)
	send("beta", 1, "other", assetItem("other", "shared-name", "unrelated", fixed.Add(-time.Minute)))
	now = fixed.Add(time.Minute)
	send("alpha", 2, "r3", assetItem("v3", "shared-name", "v3", fixed.Add(-time.Minute)))
	now = fixed.Add(2 * time.Minute)
	send("alpha", 3, "r2", assetItem("v2", "shared-name", "v2", fixed.Add(-3*time.Minute)))
	send("alpha", 4, "r1", v1)
	retired := assetItem("retired", "shared-name", "v3", now)
	retired["lifecycle"] = "retired"
	send("alpha", 5, "retirement", retired)
	ref := historyReference(t, c.Policy, source.Scope, "alpha", "shared-name")
	query := AssetHistoryQuery{At: now, KnownAt: now, Limit: 2, ConfigRevision: 1}
	first, all := readHistoryPages(t, s, ref, query)
	if first.Schema != AssetHistorySchema || first.NextBefore == "" || !first.Complete || len(all) != 4 ||
		all[0].Lifecycle != "retired" || all[0].ReceiptSequence != "5" || all[1].Version != "v3" ||
		all[2].Version != "v2" || all[2].ReceiptSequence != "3" || all[3].ReceiptSequence != "1" ||
		!reflect.DeepEqual(all, replayAssetHistory(t, s, ref, now, now)) {
		t.Fatal("history diverged from original receipt replay")
	}
	at, known := fixed.Add(-2*time.Minute), fixed.Add(time.Minute)
	_, early := readHistoryPages(t, s, ref, AssetHistoryQuery{At: at, KnownAt: known, Limit: 1})
	_, later := readHistoryPages(t, s, ref, AssetHistoryQuery{At: at, KnownAt: now, Limit: 1})
	if len(early) != 1 || early[0].Version != "v1" || len(later) != 2 || later[0].Version != "v2" ||
		!reflect.DeepEqual(early, replayAssetHistory(t, s, ref, at, known)) ||
		!reflect.DeepEqual(later, replayAssetHistory(t, s, ref, at, now)) {
		t.Fatal("late observation leaked into earlier receiver-known history")
	}
	other := historyReference(t, c.Policy, source.Scope, "beta", "shared-name")
	otherPage, otherVersions := readHistoryPages(t, s, other, query)
	if len(otherVersions) != 1 || otherPage.AssetID == first.AssetID || otherVersions[0].Version != "unrelated" {
		t.Fatal("same-name source-local assets merged")
	}
	otherGeneration, _ := strconv.ParseUint(otherVersions[0].ReceiptGeneration, 10, 64)
	cursorFromOther, err := encodeAssetHistoryCursor(other, c.Policy, first.At, first.KnownAt, first.Generation,
		query.ConfigRevision, assetVersionKey(otherVersions[0].Asset, otherGeneration))
	if err != nil {
		t.Fatal(err)
	}
	continuation := query
	continuation.Before, continuation.Generation = cursorFromOther, first.Generation
	if _, err := s.AssetHistory(t.Context(), ref, continuation); !errors.Is(err, ErrAssetQuery) {
		t.Fatal("unrelated cursor selected another asset")
	}
	continuation.Before = first.NextBefore
	continuation.At, continuation.KnownAt = at, known
	if _, err := s.AssetHistory(t.Context(), ref, continuation); !errors.Is(err, ErrAssetQuery) {
		t.Fatal("future cursor selected an invisible history version")
	}
	continuation.At, continuation.KnownAt = query.At.Add(-time.Second), query.KnownAt
	if _, err := s.AssetHistory(t.Context(), ref, continuation); !errors.Is(err, ErrAssetQuery) {
		t.Fatal("still visible anchor accepted a different effective cutoff")
	}
	continuation.At, continuation.KnownAt, continuation.ConfigRevision = query.At, query.KnownAt, query.ConfigRevision+1
	if _, err := s.AssetHistory(t.Context(), ref, continuation); !errors.Is(err, ErrAssetQuery) {
		t.Fatal("still visible anchor accepted a changed config revision")
	}
	continuation.ConfigRevision = query.ConfigRevision
	continuation.KnownAt = query.KnownAt.Add(-time.Nanosecond)
	continuation.At = continuation.KnownAt
	if _, err := s.AssetHistory(t.Context(), ref, continuation); !errors.Is(err, ErrAssetQuery) {
		t.Fatal("still visible anchor accepted different cutoffs")
	}
	missing := historyReference(t, c.Policy, source.Scope, source.ID, "unknown")
	empty, err := s.AssetHistory(t.Context(), missing, query)
	if err != nil || len(empty.Versions) != 0 || empty.NextBefore != "" {
		t.Fatal("missing identity produced retirement or another asset", err)
	}
	if _, err := s.AssetHistory(t.Context(), missing, AssetHistoryQuery{At: now, KnownAt: now, Generation: first.Generation, ConfigRevision: query.ConfigRevision, Before: first.NextBefore}); !errors.Is(err, ErrAssetQuery) {
		t.Fatal("cursor accepted against missing history")
	}
	send("alpha", 6, "unrelated", assetItem("other-asset", "separate", "v1", now))
	fresh, _ := readHistoryPages(t, s, ref, query)
	continuation.At, continuation.KnownAt, continuation.Generation = query.At, query.KnownAt, fresh.Generation
	if fresh.Generation == first.Generation {
		t.Fatal("fixture did not advance the receiver generation")
	}
	if _, err := s.AssetHistory(t.Context(), ref, continuation); !errors.Is(err, ErrAssetQuery) {
		t.Fatal("old cursor accepted against a new receiver generation")
	}
	// A newer source generation invalidates an earlier continuation and
	// the currently withdrawn source exposes no historical versions.
	c.Grants[0].Generation++
	c.Grants[0].Revoked = true
	if err := s.Reload(c); err != nil {
		t.Fatal(err)
	}
	continuation.At, continuation.KnownAt = query.At, query.KnownAt
	if _, err := s.AssetHistory(t.Context(), ref, continuation); !errors.Is(err, ErrAssetViewChanged) {
		t.Fatal("withdrawal did not invalidate the continuation")
	}
	withdrawn, err := s.AssetHistory(t.Context(), ref, query)
	if err != nil || withdrawn.Source.Active || len(withdrawn.Versions) != 0 || withdrawn.NextBefore != "" {
		t.Fatal("withdrawn source exposed historic versions", err)
	}
}

func TestAssetHistoryBeyondRawSnapshotAgainstReplayAndRestart(t *testing.T) {
	now := fixed
	c := fixture(now)
	c.Policy.Sources[0].Schema, c.Policy.Sources[0].AuthorityRef = ingest.AssetInventorySchema, "source-owner"
	source := c.Policy.Sources[0]
	path := filepath.Join(t.TempDir(), "long-history.db")
	s, err := open(path, c, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			_ = s.Close()
		}
	}()
	for seq := 1; seq <= 270; seq++ {
		now = fixed.Add(time.Duration(seq) * time.Second)
		event := fmt.Sprintf("version-%d", seq)
		wire := inventoryWire(t, c, source.ID, seq, event, now, assetItem(event, "long-lived", event, now.Add(-time.Second)))
		invoke(t, s, request(source.ID, seq, wire), 201, "accepted")
	}
	ref := historyReference(t, c.Policy, source.Scope, source.ID, "long-lived")
	query := AssetHistoryQuery{At: now, KnownAt: now, Limit: 23}
	first, all := readHistoryPages(t, s, ref, query)
	oracle := replayAssetHistory(t, s, ref, now, now)
	if len(all) != 270 || !reflect.DeepEqual(all, oracle) || first.NextBefore == "" {
		t.Fatal("historical query used the bounded raw snapshot")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = open(path, c, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	query.Generation = first.Generation
	reopened, replay := readHistoryPages(t, s, ref, query)
	if !reflect.DeepEqual(reopened.Versions, first.Versions) || reopened.NextBefore != first.NextBefore || !reflect.DeepEqual(replay, oracle) {
		t.Fatal("restart changed recorded observation or receipt identity")
	}
}

func TestAssetHistoryLegacyIdentityOutsideReferenceProfile(t *testing.T) {
	now := fixed
	c := fixture(now)
	source := c.Policy.Sources[0]
	s := openTest(t, filepath.Join(t.TempDir(), "legacy-native.db"), c, func() time.Time { return now })
	names := []string{"legacy/中文 部署", "English/ " + strings.Repeat("long", 45)}
	var records []item
	for i, name := range names {
		records = append(records, item{"event_id": fmt.Sprintf("event-%d", i), "observed_at": now.Add(-time.Minute),
			"deployment_id": name, "asset_ref": "agent:sample"})
	}
	wire := inventoryWire(t, c, source.ID, 1, "legacy", now, records...)
	invoke(t, s, request(source.ID, 1, wire), 201, "accepted")
	inventory, err := s.AssetPage(t.Context(), source.Scope, AssetQuery{})
	if err != nil || len(inventory.Assets) != len(names) {
		t.Fatal("existing legacy inventory fixture unavailable", err)
	}
	for _, asset := range inventory.Assets {
		ref := AssetHistoryReference{Scope: asset.Scope, SourceID: asset.SourceID, AssetID: asset.AssetID}
		history, err := s.AssetHistory(t.Context(), ref, AssetHistoryQuery{})
		if err != nil || len(history.Versions) != 1 || history.NativeID != asset.NativeID ||
			!reflect.DeepEqual(history.Versions[0].Asset, asset) || history.Versions[0].ReceiptSequence != "1" {
			t.Fatal("legacy native identity could not be read exactly", err)
		}
	}
}

func TestAssetHistoryRejectsReceiptBeyondVerifiedSourceHead(t *testing.T) {
	now := fixed
	c := fixture(now)
	c.Policy.Sources[0].Schema, c.Policy.Sources[0].AuthorityRef = ingest.AssetInventorySchema, "alpha-owner"
	source := c.Policy.Sources[0]
	s := openTest(t, filepath.Join(t.TempDir(), "retreated-head.db"), c, func() time.Time { return now })
	for seq := 1; seq <= 2; seq++ {
		name := fmt.Sprintf("version-%d", seq)
		now = now.Add(time.Minute)
		invoke(t, s, request(source.ID, seq, inventoryWire(t, c, source.ID, seq, name, now,
			assetItem(name, "asset", name, now.Add(-time.Second)))), 201, "accepted")
	}
	ref := historyReference(t, c.Policy, source.Scope, source.ID, "asset")
	query := AssetHistoryQuery{At: now, KnownAt: now}
	page, err := s.AssetHistory(t.Context(), ref, query)
	if err != nil || len(page.Versions) != 2 {
		t.Fatal("original history unavailable", err)
	}
	var originalReceipts string
	// Simulate a locally inconsistent rollback of just the acknowledged
	// source head and index checkpoint. Preserve both original receipts,
	// the second version, and the higher whole-store generation.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		m, err := s.loadManifest(tx, s.reg, now)
		if err != nil {
			return err
		}
		index, err := openAssetIndex(tx, m, source.Scope)
		if err != nil {
			return err
		}
		state, err := index.load()
		if err != nil {
			return err
		}
		first, err := readRecord(tx, source.ID, 1)
		if err != nil {
			return err
		}
		raw, err := assetFixtureBytes(tx.Bucket(receipts))
		if err != nil {
			return err
		}
		originalReceipts = evidence.HashBytes(raw)
		p := m.Sources[source.ID]
		p.Sequence, p.LastReceipt, p.ReceivedAt = first.Sequence, first.Generation, first.ReceivedAt
		point := state.Points[source.ID]
		point.Sequence, point.Generation, point.GrantGeneration, point.ReceivedAt =
			first.Sequence, first.Generation, first.GrantGeneration, first.ReceivedAt
		state.Points[source.ID] = point
		if err := checkpointIndex(index).Put("asset", "state", state); err != nil {
			return err
		}
		return m.save(tx)
	}); err != nil {
		t.Fatal(err)
	}
	if after, err := s.AssetHistory(t.Context(), ref, query); !errors.Is(err, errCorrupt) || len(after.Versions) != 0 {
		t.Fatal("orphan original receipt beyond source head was exposed", err)
	}
	if after, err := s.AssetPage(t.Context(), ref.Scope, AssetQuery{}); !errors.Is(err, errCorrupt) || len(after.Assets) != 0 {
		t.Fatal("ordinary asset read exposed the orphan version", err)
	}
	if err := s.db.View(func(tx *bolt.Tx) error {
		raw, err := assetFixtureBytes(tx.Bucket(receipts))
		if err != nil {
			return err
		}
		if evidence.HashBytes(raw) != originalReceipts {
			return errCorrupt
		}
		return nil
	}); err != nil {
		t.Fatal("negative read modified original receipts", err)
	}
}
