package livefeed

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// A derived row must remain bound to the registered inventory and original
// source identity, even if a recognized index writer saved a checksum-valid row.
func TestAssetPagesRejectInconsistentDerivedIdentity(t *testing.T) {
	now := fixed
	c := fixture(now)
	c.Policy.Sources[0].Schema = ingest.AssetInventorySchema
	c.Policy.Sources[0].AuthorityRef = "fixture-owner"
	source := c.Policy.Sources[0]
	c.Policy.Sources[1].Scope = source.Scope
	c.Policy.Sources[1].AuthorityRef = "legacy-owner"
	s := openTest(t, filepath.Join(t.TempDir(), "identity.db"), c, func() time.Time { return now })
	invoke(t, s, request(source.ID, 1, inventoryWire(t, c, source.ID, 1, "r1", now,
		assetItem("asset-event", "native-a", "v1", now.Add(-time.Minute)))), 201, "accepted")
	invoke(t, s, request("beta", 1, inventoryWire(t, c, "beta", 1, "legacy", now,
		item{"event_id": "legacy-event", "observed_at": now.Add(-time.Minute), "deployment_id": "native-b", "asset_ref": "agent:sample"})), 201, "accepted")
	beforeCorrection := now
	now = now.Add(time.Minute)
	invoke(t, s, request(source.ID, 2, inventoryWire(t, c, source.ID, 2, "r2", now,
		assetItem("asset-correction", "native-a", "v2", beforeCorrection.Add(-30*time.Second)))), 201, "accepted")
	var previousReceipt record
	if err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		previousReceipt, err = readRecord(tx, source.ID, 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	query := AssetQuery{At: now, KnownAt: now}
	ref := assetgraph.RelationEndpoint{SourceID: source.ID, Scope: source.Scope, NativeID: "native-a"}
	historyRef := historyReference(t, c.Policy, source.Scope, source.ID, "native-a")
	references := []assetgraph.RelationEndpoint{ref, {SourceID: "beta", Scope: source.Scope, NativeID: "native-b"}}
	expected := replayAssets(t, s, source.Scope, now, now)
	if len(expected) != 2 {
		t.Fatal("fixture requires a typed asset and a legacy asset")
	}
	checkReplay := func(t *testing.T) {
		t.Helper()
		page, err := s.AssetPage(t.Context(), source.Scope, query)
		if err != nil || !page.Complete || !reflect.DeepEqual(page.Assets, expected) {
			t.Fatalf("ordinary asset page differs from original receipts: %v", err)
		}
		exact, err := s.ExactAssetPage(t.Context(), source.Scope, references, query)
		if err != nil || !exact.Complete || len(exact.Assets) != len(expected) {
			t.Fatalf("exact asset page failed legacy and typed readback: %v", err)
		}
		slices.SortFunc(exact.Assets, func(a, b assetgraph.Asset) int { return strings.Compare(a.AssetID, b.AssetID) })
		if !reflect.DeepEqual(exact.Assets, expected) {
			t.Fatal("exact asset page differed from original receipts")
		}
		history, err := s.AssetHistory(t.Context(), historyRef, AssetHistoryQuery{At: now, KnownAt: now})
		if err != nil || len(history.Versions) != 2 || history.Versions[0].ReceiptSequence != "2" ||
			history.Versions[1].ReceiptSequence != "1" {
			t.Fatal("asset history lost original receipt lineage", err)
		}
	}
	checkReplay(t)
	id, err := ref.AssetID(c.Policy.TenantID, c.Policy.Region)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		alter func(*assetgraph.Asset, *uint64, *uint64)
	}{
		{"tenant", func(a *assetgraph.Asset, _, _ *uint64) { a.TenantID = "unrelated-tenant" }},
		{"region", func(a *assetgraph.Asset, _, _ *uint64) { a.Region = "unrelated-region" }},
		{"native-identity", func(a *assetgraph.Asset, _, _ *uint64) { a.NativeID = "different-native" }},
		{"source-run-reference", func(a *assetgraph.Asset, _, _ *uint64) { a.SourceRunID = "invalid-reference" }},
		{"reported-lineage", func(a *assetgraph.Asset, _, _ *uint64) { a.Trust = "verified" }},
		{"original-source-run", func(a *assetgraph.Asset, _, _ *uint64) { a.SourceRunID = previousReceipt.RunID }},
		{"wrong-receipt-sequence", func(_ *assetgraph.Asset, seq, _ *uint64) { *seq = 1 }},
		{"nonexistent-receipt-sequence", func(_ *assetgraph.Asset, seq, _ *uint64) { *seq = 42 }},
		{"wrong-receipt-generation", func(_ *assetgraph.Asset, _, generation *uint64) { *generation = previousReceipt.Generation }},
		{"wrong-receipt-time", func(a *assetgraph.Asset, _, _ *uint64) { a.ReceivedAt = a.ReceivedAt.Add(-time.Second) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := s.db.Update(func(tx *bolt.Tx) error {
				m, err := load(tx, s.reg, now)
				if err != nil {
					return err
				}
				index, err := openAssetIndex(tx, m, source.Scope)
				if err != nil {
					return err
				}
				versions := index.bucket.Bucket(assetRows).Bucket([]byte(source.ID)).Bucket([]byte(id)).Bucket(assetVersions)
				key, value := versions.Cursor().Last()
				key = bytes.Clone(key)
				const valuePrefixLen = assetRowDigestLen + assetRowSequenceLen
				sequence := binary.BigEndian.Uint64(value[assetRowDigestLen:valuePrefixLen])
				generation := binary.BigEndian.Uint64(key[24:32])
				var asset assetgraph.Asset
				if err := json.Unmarshal(value[valuePrefixLen:], &asset); err != nil {
					return err
				}
				test.alter(&asset, &sequence, &generation)
				raw, err := json.Marshal(asset)
				if err != nil {
					return err
				}
				payload := append(binary.BigEndian.AppendUint64(nil, sequence), raw...)
				alteredKey := assetVersionKey(asset, generation)
				checksum := evidence.HashBytes(append(bytes.Clone(alteredKey), payload...))
				if err := versions.Delete(key); err != nil {
					return err
				}
				return versions.Put(alteredKey, append([]byte(checksum), payload...))
			}); err != nil {
				t.Fatal(err)
			}
			if page, err := s.AssetPage(t.Context(), source.Scope, query); !errors.Is(err, errCorrupt) || len(page.Assets) != 0 {
				t.Errorf("ordinary page published an inconsistent derived row: %v", err)
			}
			if page, err := s.ExactAssetPage(t.Context(), source.Scope, references, query); !errors.Is(err, errCorrupt) || len(page.Assets) != 0 {
				t.Errorf("exact page published an inconsistent derived row: %v", err)
			}
			if history, err := s.AssetHistory(t.Context(), historyRef, AssetHistoryQuery{At: now, KnownAt: now}); !errors.Is(err, errCorrupt) || len(history.Versions) != 0 {
				t.Errorf("history published an inconsistent derived row: %v", err)
			}
			// Invalidate the derived transaction marker. A fresh index rebuilds
			// from original receipts and restores both kinds without migration.
			if err := s.db.Update(func(tx *bolt.Tx) error {
				_, err := tx.CreateBucket([]byte("legacy-transaction-" + test.name))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			checkReplay(t)
		})
	}
}
