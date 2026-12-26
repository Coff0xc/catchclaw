package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

type layoutWitness struct {
	digest         [sha256.Size]byte
	generation     uint64
	sources, clock int
}

func newLayoutTestStore(t *testing.T) *Store {
	t.Helper()
	scope := ingest.Scope{Environment: "unit", Connector: "refund"}
	policy := ingest.Policy{Schema: ingest.PolicySchema, TenantID: "trusted", Region: "eu-demo",
		DataClass: "synthetic", Purpose: "risk_assessment", Sources: []ingest.Source{{ID: "only", Schema: ingest.BehaviorTasksSchema, Scope: scope}}}
	s, err := Open(filepath.Join(t.TempDir(), "prepare.db"), policy, scope, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestCheckpointPreparationAlwaysChecksOriginalSources(t *testing.T) {
	s := newLayoutTestStore(t)
	policy, scope := s.policy, s.scope
	at := time.Unix(300, 0).UTC()
	run := ingest.SourceRun{Schema: ingest.SourceRunSchema, TenantID: policy.TenantID, Region: policy.Region, Scope: scope,
		RunID: evidence.HashBytes([]byte("original")), SourceID: "only", Format: ingest.BehaviorTasksSchema,
		EndedAt: &at, Purpose: policy.Purpose, DataClass: policy.DataClass}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		_, err := persistRun(tx, ingest.Batch{Run: run}, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := s.BuildCheckpoint(ctx, at, at); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.PrepareCheckpoint(ctx, at, time.Time{}); !ok || err != nil {
		t.Fatalf("initial preparation failed: %v", err)
	}
	for _, mode := range []string{"policy", "scope", "registration"} {
		original := s.policy
		switch mode {
		case "policy":
			s.policy.Purpose = "other"
		case "scope":
			s.policy.Sources = nil
		case "registration":
			s.policy.Sources = append([]ingest.Source{policy.Sources[0]}, policy.Sources[0])
		}
		if ok, err := s.PrepareCheckpoint(ctx, at, at); ok || err == nil {
			t.Fatalf("cached proof ignored %s", mode)
		}
		if _, err := s.CheckpointPage(ctx, "any", at, at, QueryOptions{}); err == nil {
			t.Fatalf("query ignored %s", mode)
		}
		s.policy = original
	}
	// Prime the ordinary memoized directory, then simulate an untracked
	// commit at the same evidence generation. Rewriting the transaction seal
	// must not hide a foreign or inconsistent source behind that directory.
	if err := s.db.View(func(tx *bolt.Tx) error {
		_, err := s.visibleRuns(ctx, tx, 1, at, nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"scope", "tenant", "registration", "clock", "key", "format", "gap"} {
		err := s.db.Update(func(tx *bolt.Tx) error {
			bad := run
			later := at.Add(time.Minute)
			switch mode {
			case "scope":
				bad.Scope.Connector = "foreign"
			case "tenant":
				bad.TenantID = "foreign"
			case "registration":
				bad.SourceID = "not-registered"
			case "clock":
				bad.EndedAt = &later
			case "key":
				bad.RunID = evidence.HashBytes([]byte("different"))
			case "format":
				bad.Format = ingest.BehaviorGrantsSchema
			case "gap":
				signal := SourceSignal{SourceID: "other", State: "gap", At: at, KnownAt: at, EvidenceRef: "gap"}
				if err := putJSON(tx.Bucket(gapBucket), []byte("extra"), signal); err != nil {
					return err
				}
			}
			runs := tx.Bucket(runsBucket)
			k, _ := runs.Cursor().First()
			if err := putJSON(runs, bytes.Clone(k), bad); err != nil {
				return err
			}
			next := s.checkpoint.catalog
			next.Transaction = tx.ID()
			header, err := next.encode()
			if err != nil {
				return err
			}
			return tx.Bucket(checkpointBucket).Put(checkpointHeader, header)
		})
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := s.PrepareCheckpoint(ctx, at, at); ok || err == nil {
			t.Fatalf("accepted changed original %s", mode)
		}
		if _, err := s.RepackCheckpoint(ctx, at, at); err == nil {
			t.Fatalf("preserved changed original %s", mode)
		}
		if mode != "gap" {
			err := s.db.View(func(tx *bolt.Tx) error {
				_, err := s.visibleRuns(ctx, tx, 1, at, nil)
				return err
			})
			if err == nil {
				t.Fatalf("dynamic fallback reused stale headers after changed %s", mode)
			}
		}
	}
}

func TestCheckpointRejectsChangedCoverageMarkers(t *testing.T) {
	ctx := t.Context()
	at := time.Unix(300, 0).UTC()
	original := SourceSignal{SourceID: "only", State: "gap", At: at, KnownAt: at, EvidenceRef: "witness"}
	for _, mode := range []string{"state", "witness", "time", "scope", "replacement", "hidden"} {
		t.Run(mode, func(t *testing.T) {
			s := newLayoutTestStore(t)
			if _, err := s.Mark(original); err != nil {
				t.Fatal(err)
			}
			if c, err := s.Mark(original); err != nil || !c.Replayed || c.Generation != 1 {
				t.Fatalf("expected a verified redelivery: %+v %v", c, err)
			}
			bad := original
			switch mode {
			case "state":
				bad.State = "unrecognized"
			case "witness":
				bad.EvidenceRef = ""
			case "time":
				bad.KnownAt = at.Add(-time.Second)
			case "scope":
				bad.SourceID = "unknown"
			case "replacement":
				bad.State = "reconciled"
			case "hidden":
				bad.KnownAt = at.Add(time.Second)
			}
			// Semantic validation must reject malformed records even with a
			// matching hash. Valid-looking replacements keep the old key.
			record := bad
			replaced := mode == "replacement" || mode == "hidden"
			if replaced {
				record = original
			}
			digest, err := evidence.HashValue(record)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.db.Update(func(tx *bolt.Tx) error {
				return putJSON(tx.Bucket(gapBucket), []byte(digest), bad)
			}); err != nil {
				t.Fatal(err)
			}
			if replaced {
				if c, err := s.Mark(original); err == nil || c.Replayed {
					t.Fatalf("acknowledged changed signal: %+v %v", c, err)
				}
			}
			if _, err := s.BuildCheckpoint(ctx, at, at); err == nil {
				t.Fatal("built a checkpoint with invalid coverage")
			}
			if _, err := s.Query(ctx, "any", at, at, true); err == nil {
				t.Fatal("accepted invalid coverage on dynamic replay")
			}
		})
	}
}

func TestCheckpointLayoutValidatesEveryPage(t *testing.T) {
	for _, mode := range []string{"normal", "opaque"} {
		t.Run(mode, func(t *testing.T) {
			at := time.Unix(200, 0).UTC()
			c := checkpointCatalog{PageSchema: firstPageSchema, At: at, KnownAt: at}
			src := pagePacker{catalog: &c, sources: map[pageSource]uint32{}}
			id := evidence.HashBytes([]byte("canonical"))
			if mode == "opaque" {
				id = "noncanonical"
			}
			page := Page{Schema: firstPageSchema, RootTaskID: "A-Ω", At: at, KnownAt: at, FullReportDigest: evidence.HashBytes([]byte("full")),
				Evidence: []verification.BehaviorCitation{{ObservationRef: id, SourceRunRef: "source", Revision: "révision"}}}
			if err := src.add(page); err != nil {
				t.Fatal(err)
			}
			src.flush()
			raw := src.segments[0]
			part := c.Segments[0]
			out := c
			out.Segments = nil
			out.Bytes = 0
			dst := pagePacker{catalog: &out}
			var prior relationKey
			if err := dst.copyEntries(t.Context(), raw, part, pageEntrySize, &prior, sha256.New()); err != nil {
				t.Fatal(err)
			}
			dst.flush()
			if len(dst.segments) != 1 || !bytes.Equal(dst.segments[0], raw) {
				t.Fatal("a single oversized row changed")
			}
			if err := dst.copyEntries(t.Context(), raw, part, pageSegmentLimit, &prior, sha256.New()); err == nil {
				t.Fatal("accepted a repeated task key")
			}
			for _, edit := range []string{"hash", "key", "offset", "size", "body", "last", "extent"} {
				bad, header := bytes.Clone(raw), part
				switch edit {
				case "hash":
					bad[32] ^= 1
				case "key":
					bad[0] ^= 1
				case "offset":
					binary.BigEndian.PutUint32(bad[64:], 0)
				case "size":
					binary.BigEndian.PutUint32(bad[68:], 0xffffffff)
				case "body":
					bad[pageEntrySize] = 227
				case "last":
					header.Last[0] ^= 1
				case "extent":
					bad = append(bad, 0)
				}
				dst = pagePacker{catalog: &out}
				prior = relationKey{}
				if err := dst.copyEntries(t.Context(), bad, header, pageSegmentLimit, &prior, sha256.New()); err == nil {
					t.Fatalf("accepted invalid %s", edit)
				}
			}
		})
	}
}

func readLayoutWitness(t *testing.T, db *bolt.DB) layoutWitness {
	t.Helper()
	h := sha256.New()
	var result layoutWitness
	err := db.View(func(tx *bolt.Tx) error {
		result.generation = tx.Bucket(metaBucket).Sequence()
		for _, name := range [][]byte{runsBucket, timeBucket, gapBucket, checkpointBucket} {
			bucket := tx.Bucket(name)
			if bucket == nil {
				continue
			}
			stats := bucket.Stats()
			t.Logf("%s rows=%d leaf_pages=%d used=%d allocated=%d", name, stats.KeyN, stats.LeafPageN, stats.BranchInuse+stats.LeafInuse, stats.BranchAlloc+stats.LeafAlloc)
			if bytes.Equal(name, checkpointBucket) {
				continue
			}
			if bytes.Equal(name, runsBucket) {
				result.sources = stats.KeyN
			}
			if bytes.Equal(name, timeBucket) {
				result.clock = stats.KeyN
			}
			_, _ = h.Write(name)
			_, _ = h.Write(binary.BigEndian.AppendUint64(nil, bucket.Sequence()))
			if err := bucket.ForEach(func(k, v []byte) error {
				_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(k))))
				_, _ = h.Write(k)
				_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(v))))
				_, _ = h.Write(v)
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	copy(result.digest[:], h.Sum(nil))
	return result
}

func layoutFixture(t *testing.T, path string, writer bool) *Store {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "examples", "enterprise", "behavior", "demo", "import-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ingest.ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	scope := ingest.Scope{Environment: "prod-sim", Connector: "refund-shared"}
	var s *Store
	if writer {
		s, err = OpenForTaskIndex(path, policy, scope)
	} else {
		s, err = Open(path, policy, scope, true)
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Read two already measured copies in fresh handles after maintenance.
// Keep this off the startup path of both measurements.
func TestCompareRefundLayoutCopies(t *testing.T) {
	control, packed := os.Getenv("CATCHCLAW_REFUND_REPACK_CONTROL"), os.Getenv("CATCHCLAW_REFUND_REPACK_RESULT")
	if control == "" || packed == "" {
		t.Skip("requires two separate synthetic checkpoint copies")
	}
	assert := func(path string) layoutWitness {
		s := layoutFixture(t, path, false)
		defer s.Close()
		return readLayoutWitness(t, s.db)
	}
	before, after := assert(control), assert(packed)
	if control == packed || before != after || before.generation != 428 || before.sources != 428 || before.clock != 428 {
		t.Fatal("unexpected source or clock differences after restart")
	}
	t.Logf("generation=%d independent_headers=%d sources_sha256=%x", before.generation, before.sources, before.digest)
}

// Optional layout experiment on an isolated copy of an existing checkpoint.
// Alternate group targets are confined to this test and do not configure a reader.
func TestRepackRefundCheckpointCopy(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_REPACK_COPY")
	if path == "" {
		t.Skip("requires a disposable copy of the scale checkpoint")
	}
	target := pageSegmentLimit
	if flag := os.Getenv("CATCHCLAW_REFUND_REPACK_GROUP_KIB"); flag != "" {
		n, err := strconv.Atoi(flag)
		if err != nil || n < 4 || n > 8192 {
			t.Fatal("expected 4..8192 KiB")
		}
		target = n << 10
	}
	start := time.Now()
	s := layoutFixture(t, path, true)
	defer s.Close()
	open := time.Since(start)
	at := time.Date(2026, 12, 20, 10, 10, 0, 0, time.UTC)
	before := readLayoutWitness(t, s.db)
	if before.generation != 428 || before.sources != before.clock {
		t.Fatal("expected the original scale fixture")
	}
	var mem1, mem2 runtime.MemStats
	runtime.ReadMemStats(&mem1)
	start = time.Now()
	r, err := s.repackCheckpoint(t.Context(), at, at, target)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&mem2)
	if err != nil {
		t.Fatal(err)
	}
	if r.Tasks != 20000 || r.Bytes != 50907000 || before != readLayoutWitness(t, s.db) {
		t.Fatal("source or page counts changed")
	}
	t.Logf("open_ms=%.3f target_bytes=%d repack_ms=%.3f total_alloc_bytes=%d sources_sha256=%x report=%+v", float64(open)/1e6, target, float64(elapsed)/1e6, mem2.TotalAlloc-mem1.TotalAlloc, before.digest, r)
}

func TestCheckpointRepackRollbackAndExactHeaderKeys(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "layout.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{metaBucket, runsBucket, timeBucket, gapBucket} {
			b, err := tx.CreateBucket(name)
			if err != nil {
				return err
			}
			if err := b.SetSequence(17); err != nil {
				return err
			}
		}
		for i := range 300 {
			k := sha256.Sum256([]byte(fmt.Sprint(i)))
			if err := tx.Bucket(runsBucket).Put(k[:], bytes.Repeat(k[:], 25)); err != nil {
				return err
			}
			if err := tx.Bucket(timeBucket).Put(k[:], nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	before := readLayoutWitness(t, db)
	for _, scenario := range []string{"late_failure", "cancel", "unsupported", "success"} {
		err := db.Update(func(tx *bolt.Tx) error {
			if err := repackSourceBucket(t.Context(), tx, runsBucket); err != nil {
				return err
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if scenario == "cancel" {
				cancel()
			}
			if scenario == "unsupported" {
				return repackSourceBucket(ctx, tx, gapBucket)
			}
			if err := repackSourceBucket(ctx, tx, timeBucket); err != nil {
				return err
			}
			if scenario == "late_failure" {
				return fmt.Errorf("stop before publication")
			}
			return nil
		})
		if (err == nil) != (scenario == "success") || readLayoutWitness(t, db) != before {
			t.Fatalf("failed header rollback %s: %v", scenario, err)
		}
	}
}
