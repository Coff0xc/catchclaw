package livefeed

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

// Exercise every unmodified producer export in the seven-source refund demo.
// The operator sets purpose and grants independently, outside the requests.
func TestRefundPushFromDemoFiles(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "examples", "enterprise", "behavior", "demo", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	p, err := ingest.ParsePolicy(read("import-policy"))
	if err != nil {
		t.Fatal(err)
	}
	p.Purpose = ingest.RuntimePurpose
	c := Config{Policy: p}
	for _, src := range p.Sources {
		c.Grants = append(c.Grants, Grant{SourceID: src.ID, Generation: 1, TokenSHA256: digest(token(src.ID)),
			NotBefore: fixed.Add(-time.Minute), ExpiresAt: fixed.Add(time.Minute)})
	}
	s := openTest(t, filepath.Join(t.TempDir(), "refund.db"), c, func() time.Time { return fixed })
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	for _, src := range p.Sources {
		for _, want := range []int{201, 200} {
			got, r, err := post(t.Context(), server, src.ID, 1, string(read(src.ID)))
			if err != nil || got != want || r.Sequence != 1 || !r.ReceivedAt.Equal(fixed) {
				t.Fatalf("%s status=%d %v", src.ID, got, err)
			}
		}
	}
	snap := view(t, s, 0)
	if !snap.Complete || len(snap.Sources) != 7 || len(snap.Batches) != 7 || snap.Generation != 8 {
		t.Fatal("expected seven committed sources")
	}
	n := 0
	for i, b := range snap.Batches {
		if b.Batch.Run.SourceID != p.Sources[i].ID || b.Sequence != 1 {
			t.Fatal("registration order replaced commit order")
		}
		n += len(b.Batch.Observations)
	}
	t.Logf("registered=%d accepted=%d replayed=%d observations=%d generation=%d complete=%t",
		len(snap.Sources), len(snap.Batches), len(p.Sources), n, snap.Generation, snap.Complete)
}

func TestBoundedSnapshotAndMissingProof(t *testing.T) {
	cfg := fixture(fixed)
	clock := func() time.Time { return fixed }
	path := filepath.Join(t.TempDir(), "snapshot.db")
	s := openTest(t, path, cfg, clock)
	for i := 1; i <= 3; i++ {
		invoke(t, s, request("alpha", i, body("alpha", i)), 201, "accepted")
	}
	if got := view(t, s, 3); !got.Complete || len(got.Batches) != 3 {
		t.Fatal("exact limit mislabeled")
	}
	// Lose only the oldest payload. A one-item suffix cannot touch it,
	// while a purported full read or replay must not acknowledge it.
	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(batches).Delete(generationKey(2)) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path, cfg, clock)
	if got := view(t, s, 1); got.Complete || len(got.Batches) != 1 || got.Batches[0].Sequence != 3 {
		t.Fatal("expanded user limit")
	}
	if snap, err := s.Snapshot(t.Context(), 0); err != errCorrupt || len(snap.Batches) != 0 {
		t.Fatalf("reported success with lost body: %v", err)
	}
	invoke(t, s, request("alpha", 1, body("alpha", 1)), 503, "inconsistent_store")
	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(receipts).Delete(receiptKey("alpha", 3)) }); err != nil {
		t.Fatal(err)
	}
	invoke(t, s, request("alpha", 4, body("alpha", 4)), 503, "inconsistent_store")
	if snap, err := s.Snapshot(t.Context(), 1); err != errCorrupt || len(snap.Batches) != 0 {
		t.Fatal("published a head without a receipt")
	}
	if g, err := s.Generation(t.Context()); err != nil || g != 4 {
		t.Fatalf("metadata-only read: %d %v", g, err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(meta).Delete(checksumKey) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Generation(t.Context()); err != errCorrupt {
		t.Fatal("missing progress checksum accepted")
	}
}

func TestSnapshotMaximumAndEqualTimestamps(t *testing.T) {
	cfg := fixture(fixed)
	s := openTest(t, filepath.Join(t.TempDir(), "cap.db"), cfg, func() time.Time { return fixed })
	// Build a small deterministic fixture with one transaction. The network
	// and transaction boundary are exercised separately in the loopback test.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		m, err := load(tx, s.reg, fixed)
		if err != nil {
			return err
		}
		for i := 1; i <= MaxSnapshotBatches+1; i++ {
			id := []string{"alpha", "beta"}[i%2]
			b, err := ingest.NormalizeRuntime(s.reg.producers[id].route, []byte(body(id, i)), fixed)
			if err != nil {
				return err
			}
			if err := commitBatch(t.Context(), tx, m, m.Sources[id], b, fixed); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{0, MaxSnapshotBatches, MaxSnapshotBatches + 1} {
		got := view(t, s, limit)
		if got.Complete || len(got.Batches) != MaxSnapshotBatches || got.Batches[0].Batch.Run.BatchID != "batch-2" {
			t.Fatal("unbounded or incomplete extraction")
		}
		for i, b := range got.Batches {
			if b.Batch.Run.SourceID != []string{"alpha", "beta"}[i%2] {
				t.Fatal("source order replaced receipt order")
			}
		}
	}
}

func TestSnapshotExpirationAndEmptyExport(t *testing.T) {
	cfg := fixture(fixed)
	cfg.Grants[0].ExpiresAt = fixed.Add(time.Minute)
	s := openTest(t, filepath.Join(t.TempDir(), "time.db"), cfg, func() time.Time { return fixed })
	prefix, _, _ := strings.Cut(body("alpha", 1), `"records":`)
	invoke(t, s, request("alpha", 1, prefix+`"records":[]}`), 201, "accepted")
	got := view(t, s, 0)
	if len(got.Batches) != 1 || got.Batches[0].Batch.Observations == nil || len(got.Batches[0].Batch.Observations) != 0 ||
		!got.Batches[0].ReceivedAt.Equal(fixed) {
		t.Fatal("empty batch lost receiver time")
	}
	calls := 0
	s.clock = func() time.Time {
		calls++
		if calls == 1 {
			return fixed
		}
		return cfg.Grants[0].ExpiresAt
	}
	if snap, err := s.Snapshot(t.Context(), 0); err != reason("snapshot_changed") || len(snap.Batches) != 0 {
		t.Fatal("expired evidence escaped capture")
	}
	if got := view(t, s, 0); got.Sources[0].Active || len(got.Batches) != 0 || got.Generation != 3 {
		t.Fatal("recheck did not observe expiry")
	}
}
