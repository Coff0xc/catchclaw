package stream

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

// Use native authorized exports and the actual index builder for the paired
// small database. The 20,000 independent tasks yield a representative 1.48MB
// compact reference value without a million-event file or external input.
func compactSealExport(t *testing.T, s *Store, source, batch string, known time.Time, rows []map[string]any) Export {
	t.Helper()
	format := ingest.BehaviorTasksSchema
	if source == "grants" {
		format = ingest.BehaviorGrantsSchema
	}
	raw, err := json.Marshal(map[string]any{"schema": format, "source_id": source, "scope": s.scope,
		"tenant_id": s.policy.TenantID, "region": s.policy.Region, "data_class": "synthetic", "batch_id": batch,
		"source_revision": "1", "mode": "full", "page": ingest.Page{Number: 1, Total: 1},
		"started_at": redeliveryAt(140), "ended_at": known, "records": rows})
	if err != nil {
		t.Fatal(err)
	}
	return Export{Source: source, Data: raw}
}

// The control is the existing managed, synchronous v1 append path. All
// original observations and delta updates use the same production functions;
// only the exact former seal carry writes into the shared overflow leaf.
func legacyCompactAppend(t *testing.T, s *Store, item Export, received time.Time) (Commit, AppendCommitStats) {
	t.Helper()
	batches, err := s.normalizeExports([]Export{item}, received)
	if err != nil {
		t.Fatal(err)
	}
	var commit Commit
	var stats AppendCommitStats
	if err := s.db.Update(func(tx *bolt.Tx) error {
		if err := checkStream(tx, s.identity); err != nil {
			return err
		}
		d := pendingDelta(tx)
		var err error
		commit, err = persistRun(tx, batches[0], d)
		if err != nil {
			return err
		}
		if commit.Replayed || d == nil {
			return fmt.Errorf("missing fresh test commit or delta")
		}
		if err := d.publish(tx); err != nil {
			return err
		}
		b := tx.Bucket(compactTaskBucket)
		seal, ok := readCompactSeal(b, tx.ID()-1, d.base, d.through)
		current := loadDelta(tx, nil)
		if !ok || current == nil || current.base != seal.base {
			return fmt.Errorf("legacy fixture has no verified prior compact seal")
		}
		seal.transaction, seal.through = tx.ID(), current.through
		if err := b.Put(compactTaskState, seal.encode()); err != nil {
			return err
		}
		tx.OnCommit(func() {
			txStats := tx.Stats()
			stats = AppendCommitStats{AllocatedBytes: txStats.GetPageAlloc(), AllocatedPages: txStats.GetPageCount(),
				Writes: txStats.GetWrite(), Write: txStats.GetWriteTime(), Spill: txStats.GetSpillTime(), Rebalance: txStats.GetRebalanceTime()}
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return commit, stats
}

func TestCompactSealSeparatesDurableWriteAmplification(t *testing.T) {
	const tasks = 20_000
	ctx := t.Context()
	baseline, _ := visibilityStore(t, 0)
	rows := make([]map[string]any, tasks)
	for i := range rows {
		id := fmt.Sprintf("compact-task-%05d", i)
		rows[i] = map[string]any{"event_id": id, "observed_at": redeliveryAt(145), "task_id": id, "deployment_id": "local", "actor_ref": "agent"}
	}
	initial := compactSealExport(t, baseline, "tasks", "base", redeliveryAt(200), rows)
	if commit, err := baseline.Append(initial.Source, initial.Data, redeliveryAt(200)); err != nil || commit.Observations != tasks {
		t.Fatal("authorized base import failed", commit, err)
	}
	report, err := baseline.BuildCompactTaskIndex(ctx)
	if err != nil || report.CompactTasks != tasks || report.CompactBytes < 1_480_000 {
		t.Fatal("representative compact directory was not built", report, err)
	}
	var beforeSeal []byte
	var dataDigest [sha256.Size]byte
	var overflow int
	copyPathA, copyPathB := filepath.Join(t.TempDir(), "legacy.db"), filepath.Join(t.TempDir(), "separated.db")
	if err := baseline.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(compactTaskBucket)
		beforeSeal = bytes.Clone(b.Get(compactTaskState))
		dataDigest = sha256.Sum256(b.Get(compactTaskData))
		stats := b.Stats()
		overflow = stats.LeafOverflowN
		if stats.LeafPageN != 1 || overflow == 0 {
			t.Fatal("expected compact references and v1 seal to share one overflow leaf", stats)
		}
		if err := tx.CopyFile(copyPathA, 0o600); err != nil {
			return err
		}
		return tx.CopyFile(copyPathB, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	legacy, err := Open(copyPathA, baseline.policy, baseline.scope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	separated, err := Open(copyPathB, baseline.policy, baseline.scope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer separated.Close()
	t.Logf("compact references=%d bytes=%d original_leaf_overflow=%d digest=%x", report.CompactTasks, report.CompactBytes, overflow, dataDigest)
	for round := range 2 {
		batch := fmt.Sprintf("grant-%d", round)
		updates := make([]map[string]any, 4)
		for i := range updates {
			id := fmt.Sprintf("compact-task-%05d", i)
			updates[i] = map[string]any{"event_id": fmt.Sprintf("%s-%d", batch, i), "observed_at": redeliveryAt(160),
				"task_id": id, "authorization_id": fmt.Sprintf("grant-%d", i), "decision": "revoked"}
		}
		known := redeliveryAt(235 + int64(round))
		item := compactSealExport(t, baseline, "grants", batch, known, updates)
		control, oldStats := legacyCompactAppend(t, legacy, item, known)
		var timing AppendTiming
		candidate, err := separated.AppendWithTiming(item.Source, item.Data, known, &timing)
		if err != nil || candidate != control || candidate.Generation != report.Generation+uint64(round)+1 || candidate.Observations != 4 ||
			timing.Outcome != "committed" || timing.CommitStats == nil {
			t.Fatal("paired write changed the checked commit", candidate, control, timing, err)
		}
		newStats := *timing.CommitStats
		t.Logf("round=%d generation=%d durable=%+v separated=%+v", round+1, candidate.Generation, oldStats, newStats)
		if oldStats.AllocatedPages <= newStats.AllocatedPages || oldStats.AllocatedBytes-newStats.AllocatedBytes < int64(report.CompactBytes/2) ||
			oldStats.Writes < 2 || newStats.Writes < 2 {
			t.Fatal("separated seal did not eliminate the compact overflow rewrite", oldStats, newStats)
		}
		if err := separated.db.View(func(tx *bolt.Tx) error {
			b := tx.Bucket(compactTaskBucket)
			if !bytes.Equal(b.Get(compactTaskState), beforeSeal) || sha256.Sum256(b.Get(compactTaskData)) != dataDigest {
				t.Fatal("ordinary carry rewrote original compact bucket contents")
			}
			if _, ok := readCompactSeal(b, tx.ID(), report.Generation, candidate.Generation); ok {
				t.Fatal("old reader accepted a stale original v1 seal")
			}
			if seal, ok := readCompactDirectorySeal(tx, b, tx.ID(), report.Generation, candidate.Generation); !ok || seal.digest != dataDigest {
				t.Fatal("new reader lacks a current independently bound seal")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	a, idA := directoryState(t, legacy)
	b, idB := directoryState(t, separated)
	if a != b || idA != idB || originalTailEvidence(t, legacy) != originalTailEvidence(t, separated) {
		t.Fatal("paired commit changed authoritative references, journals or evidence")
	}
	var want []byte
	for _, store := range []*Store{legacy, separated} {
		var timing QueryTiming
		snapshot, err := store.QueryWithOptions(ctx, "compact-task-00000", redeliveryAt(190), redeliveryAt(240), QueryOptions{Timing: &timing, CompareFull: true})
		if err != nil || timing.TaskCompactState == "" || !snapshot.ComparedFullReplay {
			t.Fatal("compact reader failed independent full replay", timing, err)
		}
		page, err := snapshot.FirstPage()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(page)
		if err != nil || want != nil && !bytes.Equal(want, raw) {
			t.Fatal("paired compact pages differ", err)
		}
		want = raw
	}
}

func checkCompactSealSelection(t *testing.T, s *Store, separated, valid bool) []byte {
	t.Helper()
	var legacy []byte
	if err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(compactTaskBucket)
		if b != nil {
			legacy = bytes.Clone(b.Get(compactTaskState))
		}
		_, active := compactDirectorySealRaw(tx, b)
		d := loadDelta(tx, nil)
		if d == nil || active != separated {
			t.Fatal("unexpected compact seal location", active, d)
		}
		seal, ok := readCompactDirectorySeal(tx, b, tx.ID(), d.base, d.through)
		if ok != valid || ok && sha256.Sum256(b.Get(compactTaskData)) != seal.digest {
			t.Fatal("compact seal validity differs from original references", valid, ok)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return legacy
}

func TestCompactSeparatedSealLifecycle(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := redeliveryAt(190), redeliveryAt(240)
	if _, err := s.RepackTaskDirectory(ctx); err != nil {
		t.Fatal(err)
	}
	legacy := checkCompactSealSelection(t, s, false, true)
	newItem := redeliveryGrant(t, s, "refund", "seal-migration", known)
	if _, err := s.Append(newItem.Source, newItem.Data, known); err != nil {
		t.Fatal(err)
	}
	if got := checkCompactSealSelection(t, s, true, true); !bytes.Equal(got, legacy) {
		t.Fatal("first carry changed the v1 seal")
	}
	before, token := sourceLayoutWitness(t, s)
	if report, err := s.RepackSourceHeaders(ctx); err != nil || !report.PreservedCompact {
		t.Fatal("source maintenance did not retain current separated compact seal", report, err)
	}
	if got, id := sourceLayoutWitness(t, s); got != before || id != token+1 {
		t.Fatal("source maintenance changed original header content")
	}
	if got := checkCompactSealSelection(t, s, true, true); !bytes.Equal(got, legacy) {
		t.Fatal("source maintenance rewrote original v1 seal")
	}
	// Simulate one actual write using the preceding reader/writer's seal
	// validation. Its v1 seal is stale, so the old writer keeps ordinary
	// indexed history and does not carry a physical compact copy.
	oldItem := redeliveryGrant(t, s, "refund", "old-writer", known)
	batches, err := s.normalizeExports([]Export{oldItem}, known)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		d := pendingDelta(tx)
		if d == nil {
			t.Fatal("missing current delta before old writer")
		}
		b := tx.Bucket(compactTaskBucket)
		if _, ok := readCompactSeal(b, tx.ID()-1, d.base, d.through); ok {
			t.Fatal("old writer unexpectedly accepted the stale v1 seal")
		}
		if commit, err := persistRun(tx, batches[0], d); err != nil || commit.Replayed {
			t.Fatal("old writer failed the fresh original append", commit, err)
		}
		return d.publish(tx)
	}); err != nil {
		t.Fatal(err)
	}
	checkCompactSealSelection(t, s, true, false)
	// A current writer may not revive its stale v2 seal after an old writer.
	another := redeliveryGrant(t, s, "refund", "next-writer", known)
	if _, err := s.Append(another.Source, another.Data, known); err != nil {
		t.Fatal(err)
	}
	checkCompactSealSelection(t, s, true, false)
	var timing QueryTiming
	if _, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{Timing: &timing, CompareFull: true}); err != nil || timing.TaskCompactState != "" {
		t.Fatal("stale separated seal did not use ordinary checked fallback", timing, err)
	}
	if _, err := s.RepackTaskDirectory(ctx); err != nil {
		t.Fatal(err)
	}
	checkCompactSealSelection(t, s, false, true)
	last := redeliveryGrant(t, s, "refund", "again", known)
	if _, err := s.Append(last.Source, last.Data, known); err != nil {
		t.Fatal(err)
	}
	checkCompactSealSelection(t, s, true, true)
	if _, err := s.BuildTaskIndex(ctx); err != nil {
		t.Fatal(err)
	}
	checkCompactSealSelection(t, s, false, false)
	if _, err := s.BuildCompactTaskIndex(ctx); err != nil {
		t.Fatal(err)
	}
	checkCompactSealSelection(t, s, false, true)
}

func TestCompactSeparatedSealDoesNotReviveLegacy(t *testing.T) {
	for _, mode := range []string{"empty", "checksum", "stale", "bucket"} {
		t.Run(mode, func(t *testing.T) {
			s := visibilityRefund(t)
			prepareSourceLayoutPacks(t, s)
			checkCompactSealSelection(t, s, true, true)
			// Test a conflicting old v1 seal that is exact and readable, while
			// the authoritative location is damaged. The old seal must not
			// become the active one merely because v2 validation failed.
			if err := s.updateFeed(func(tx *bolt.Tx, d *taskDelta) (bool, error) {
				b := tx.Bucket(compactTaskBucket)
				seal, ok := readCompactDirectorySeal(tx, b, tx.ID()-1, d.base, d.through)
				if !ok {
					t.Fatal("fixture has no v2 seal")
				}
				seal.transaction = tx.ID()
				if err := b.Put(compactTaskState, seal.encode()); err != nil {
					return false, err
				}
				meta := tx.Bucket(metaBucket)
				switch mode {
				case "empty":
					return true, meta.Put(compactDirectorySealKey, nil)
				case "checksum":
					raw := seal.encode()
					raw[len(raw)-1] ^= 1
					return true, meta.Put(compactDirectorySealKey, raw)
				case "stale":
					seal.transaction -= 2
					return true, writeCompactDirectorySeal(tx, seal)
				case "bucket":
					if err := meta.Delete(compactDirectorySealKey); err != nil {
						return false, err
					}
					_, err := meta.CreateBucket(compactDirectorySealKey)
					return true, err
				}
				return false, fmt.Errorf("unexpected corruption fixture")
			}); err != nil {
				t.Fatal(err)
			}
			checkCompactSealSelection(t, s, true, false)
			if err := s.db.View(func(tx *bolt.Tx) error {
				d := loadDelta(tx, nil)
				if _, ok := readCompactSeal(tx.Bucket(compactTaskBucket), tx.ID(), d.base, d.through); !ok {
					t.Fatal("fixture did not contain a valid but inactive v1 seal")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var timing QueryTiming
			if _, err := s.QueryWithOptions(t.Context(), "refund", redeliveryAt(190), redeliveryAt(240), QueryOptions{Timing: &timing, CompareFull: true}); err != nil || timing.TaskCompactState != "" {
				t.Fatal("damaged v2 selected inactive v1 instead of ordinary fallback", timing, err)
			}
			if mode == "stale" {
				if report, err := s.RepackSourceHeaders(t.Context()); err != nil || report.PreservedCompact {
					t.Fatal("source maintenance revived an intentionally stale compact seal", report, err)
				}
				checkCompactSealSelection(t, s, true, false)
			} else {
				before := captureDelivery(t, s)
				if _, err := s.RepackSourceHeaders(t.Context()); err == nil || captureDelivery(t, s) != before {
					t.Fatal("source maintenance accepted malformed effective compact seal", err)
				}
			}
			if _, err := s.RepackTaskDirectory(t.Context()); err != nil {
				t.Fatal("explicit rebuilding of verified original references failed", err)
			}
			checkCompactSealSelection(t, s, false, true)
		})
	}
}

func TestCompactBadLegacySealIsNotMigrated(t *testing.T) {
	s := visibilityRefund(t)
	if _, err := s.RepackTaskDirectory(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkCompactSealSelection(t, s, false, true)
	if err := s.updateFeed(func(tx *bolt.Tx, _ *taskDelta) (bool, error) {
		return true, tx.Bucket(compactTaskBucket).Put(compactTaskState, []byte("damaged"))
	}); err != nil {
		t.Fatal(err)
	}
	checkCompactSealSelection(t, s, false, false)
	known := redeliveryAt(240)
	item := redeliveryGrant(t, s, "refund", "damaged-legacy", known)
	if _, err := s.Append(item.Source, item.Data, known); err != nil {
		t.Fatal("fresh original append failed with damaged optional seal", err)
	}
	checkCompactSealSelection(t, s, false, false)
	if _, err := s.RepackTaskDirectory(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkCompactSealSelection(t, s, false, true)
}
