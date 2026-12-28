package livefeed

import (
	"bytes"
	"encoding/binary"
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

// Restore the preceding on-disk derived layout for this synthetic migration
// fixture. Its keys, checkpoints, epoch and identity catalog are unchanged;
// only the version values lose their new receipt-sequence prefix.
func copyAssetV1Fixture(from, to *bolt.Bucket, versions bool) error {
	return from.ForEach(func(key, value []byte) error {
		if value == nil {
			child, err := to.CreateBucket(key)
			if err != nil {
				return err
			}
			return copyAssetV1Fixture(from.Bucket(key), child, bytes.Equal(key, assetVersions))
		}
		if versions {
			data := value[assetRowDigestLen+assetRowSequenceLen:]
			checksum := evidence.HashBytes(append(bytes.Clone(key), data...))
			value = append([]byte(checksum), data...)
		}
		return to.Put(key, value)
	})
}

// Fingerprint a test bucket tree with length-delimited keys and values in
// database order, including the distinction between buckets and records.
func assetFixtureBytes(bucket *bolt.Bucket) (data []byte, err error) {
	err = bucket.ForEach(func(key, value []byte) error {
		data = binary.BigEndian.AppendUint64(data, uint64(len(key)))
		data = append(data, key...)
		if value == nil {
			data = append(data, 1)
			child, err := assetFixtureBytes(bucket.Bucket(key))
			if err != nil {
				return err
			}
			value = child
		} else {
			data = append(data, 0)
		}
		data = binary.BigEndian.AppendUint64(data, uint64(len(value)))
		data = append(data, value...)
		return nil
	})
	return data, err
}

func TestAssetReceiptLineageLayoutMigration(t *testing.T) {
	now := fixed
	c := fixture(now)
	c.Policy.Sources[0].Schema = ingest.AssetInventorySchema
	c.Policy.Sources[0].AuthorityRef = "asset-owner"
	source := c.Policy.Sources[0]
	c.Policy.Sources[1].Scope = source.Scope
	c.Policy.Sources[1].AuthorityRef = "directory-owner"
	path := filepath.Join(t.TempDir(), "lineage-migration.db")
	s := openTest(t, path, c, func() time.Time { return now })
	invoke(t, s, request(source.ID, 1, inventoryWire(t, c, source.ID, 1, "first", now,
		assetItem("initial", "native-a", "v1", fixed.Add(-time.Minute)))), 201, "accepted")
	invoke(t, s, request("beta", 1, inventoryWire(t, c, "beta", 1, "legacy", now,
		item{"event_id": "directory", "observed_at": fixed.Add(-time.Minute), "deployment_id": "native-b", "asset_ref": "agent:sample"})), 201, "accepted")
	now = fixed.Add(time.Minute)
	invoke(t, s, request(source.ID, 2, inventoryWire(t, c, source.ID, 2, "corrected", now,
		assetItem("correction", "native-a", "v2", fixed.Add(-30*time.Second)))), 201, "accepted")
	refs := []assetgraph.RelationEndpoint{
		{SourceID: source.ID, Scope: source.Scope, NativeID: "native-a"},
		{SourceID: "beta", Scope: source.Scope, NativeID: "native-b"},
	}
	queries := []AssetQuery{{At: fixed, KnownAt: fixed}, {At: fixed, KnownAt: now}}
	expected := make([][]assetgraph.Asset, len(queries))
	for i, q := range queries {
		expected[i] = replayAssets(t, s, source.Scope, q.At, q.KnownAt)
		if len(expected[i]) != 2 {
			t.Fatal("fixture requires typed and legacy assets")
		}
	}
	if reflect.DeepEqual(expected[0], expected[1]) {
		t.Fatal("late correction did not alter the receiver-known view")
	}
	checkPages := func() {
		t.Helper()
		for i, query := range queries {
			page, err := s.AssetPage(t.Context(), source.Scope, query)
			if err != nil || !page.Complete || !reflect.DeepEqual(page.Assets, expected[i]) {
				t.Fatalf("ordered view %d differs from original replay: %v", i, err)
			}
			exact, err := s.ExactAssetPage(t.Context(), source.Scope, refs, query)
			if err != nil || !exact.Complete {
				t.Fatalf("exact view %d unavailable: %v", i, err)
			}
			slices.SortFunc(exact.Assets, func(a, b assetgraph.Asset) int { return strings.Compare(a.AssetID, b.AssetID) })
			if !reflect.DeepEqual(exact.Assets, expected[i]) {
				t.Fatalf("exact view %d differs from original replay", i)
			}
		}
	}
	checkPages()
	legacyRoot := []byte("livefeed/assets/v1")
	if err := s.db.Update(func(tx *bolt.Tx) error {
		legacy, err := tx.CreateBucket(legacyRoot)
		if err != nil {
			return err
		}
		if err := copyAssetV1Fixture(tx.Bucket(assetRoot), legacy, false); err != nil {
			return err
		}
		if err := legacy.Put(assetWriter, generationKey(uint64(tx.ID()))); err != nil {
			return err
		}
		return tx.DeleteBucket(assetRoot)
	}); err != nil {
		t.Fatal(err)
	}
	// Original receipts, run witnesses, event witnesses and batch bytes must
	// stay byte-identical during migration and future index-only catch-up.
	originalBuckets := [][]byte{receipts, runs, events, batches, legacyRoot}
	snapshot := func() []string {
		t.Helper()
		var digests []string
		if err := s.db.View(func(tx *bolt.Tx) error {
			for _, name := range originalBuckets {
				data, err := assetFixtureBytes(tx.Bucket(name))
				if err != nil {
					return err
				}
				digests = append(digests, evidence.HashBytes(data))
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return digests
	}
	originals := snapshot()
	reopen := func() {
		t.Helper()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = openTest(t, path, c, func() time.Time { return now })
	}
	reopen()
	checkPages()
	reopen()
	checkPages()
	if !reflect.DeepEqual(snapshot(), originals) {
		t.Fatal("new index migration changed original or v1 bytes")
	}
	// An older writer updates its v1 marker without recognizing v2. The next
	// current reader must rebuild v2 from the same preserved body and receipts.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(legacyRoot).Put(assetWriter, generationKey(uint64(tx.ID())))
	}); err != nil {
		t.Fatal(err)
	}
	oldWriterState := snapshot()
	checkPages()
	if !reflect.DeepEqual(snapshot(), oldWriterState) || !reflect.DeepEqual(oldWriterState[:4], originals[:4]) {
		t.Fatal("new index recovery rewrote previous-version data or original evidence")
	}
}
