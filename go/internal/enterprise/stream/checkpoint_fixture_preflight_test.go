package stream

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// The frozen scale fixture has 403 initial source runs and 25 subsequent
// revocation runs. Its delta journal fingerprint is shared by the archived
// incremental, checkpoint and layout experiments.
const refundCheckpointDeltaSHA = "45789b35b936e056f791d7c4e617143f5dfc4fd0aabc3121af2f14406fb0bd36"

type refundFixtureMetadata struct {
	Generation          uint64
	DirectoryPresent    bool
	BlocksPresent       bool
	DirectoryGeneration uint64
	BlocksGeneration    uint64
	DeltaBytes          int
	DeltaSHA            string
	TailBytes           int
	TailRuns            int
}

// Inspect only bucket metadata and the bounded journal headers and summaries.
// The production readers validate the journals; no observations, payloads,
// task pages, bucket statistics or full replay are needed here.
func refundCheckpointFixtureMetadata(s *Store, base, generation uint64, tailRuns int) (refundFixtureMetadata, error) {
	var report refundFixtureMetadata
	err := s.db.View(func(tx *bolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		report.Generation = meta.Sequence()
		directory, blocks := tx.Bucket(taskDirectory), tx.Bucket(taskBlocks)
		report.DirectoryPresent, report.BlocksPresent = directory != nil, blocks != nil
		if directory != nil {
			report.DirectoryGeneration = directory.Sequence()
		}
		if blocks != nil {
			report.BlocksGeneration = blocks.Sequence()
		}
		deltaRaw := meta.Get(taskDeltaKey)
		report.DeltaBytes = len(deltaRaw)
		report.TailBytes = len(meta.Get(taskTailKey))
		if report.Generation != generation {
			return fmt.Errorf("expected stream generation %d, got %d", generation, report.Generation)
		}
		if directory == nil || blocks == nil || report.DirectoryGeneration != base || report.BlocksGeneration != base {
			return fmt.Errorf("expected both task index buckets at generation %d", base)
		}
		delta := loadDelta(tx, nil)
		if delta == nil || delta.base != base || delta.through != generation {
			return fmt.Errorf("missing or invalid continuous task delta from %d through %d", base, generation)
		}
		report.DeltaSHA = fmt.Sprintf("%x", sha256.Sum256(deltaRaw))
		runs := delta.readRuns(tx, tx.ID())
		report.TailRuns = len(runs)
		if report.TailRuns != tailRuns {
			return fmt.Errorf("expected %d verified tail run summaries for this transaction, got %d", tailRuns, report.TailRuns)
		}
		return nil
	})
	return report, err
}

// Run this as a separate, read-only preflight on the closed synthetic source,
// before creating any timed copy. A pass only establishes metadata eligibility.
func TestPreflightRefundCheckpointFixture(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_PREFLIGHT_DB")
	if path == "" {
		t.Skip("set CATCHCLAW_REFUND_PREFLIGHT_DB to the closed synthetic scale fixture")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	s := layoutFixture(t, path, false)
	defer s.Close()
	report, err := refundCheckpointFixtureMetadata(s, 403, 428, 25)
	t.Logf("source_bytes=%d source_mtime=%s metadata=%+v", info.Size(), info.ModTime().UTC(), report)
	if err != nil {
		t.Fatal(err)
	}
	if report.DeltaSHA != refundCheckpointDeltaSHA {
		t.Fatal("task delta differs from the frozen scale fixture")
	}
	t.Log("metadata preflight passed; observation count, fact digest, page parity and latency require separate verification")
}

func TestRefundCheckpointFixtureMetadata(t *testing.T) {
	for _, failure := range []string{"valid", "unindexed early generation", "split index", "missing delta", "damaged delta", "missing tail", "damaged tail", "stale tail"} {
		t.Run(failure, func(t *testing.T) {
			s := overlapStore(t)
			appendOverlap(t, s, 10, overlapFact("first", 1, `{"task_id":"A","transaction_id":"old"}`))
			if failure != "unindexed early generation" {
				if _, err := s.BuildTaskIndex(t.Context()); err != nil {
					t.Fatal(err)
				}
				appendOverlap(t, s, 20, overlapFact("next", 2, `{"task_id":"A","transaction_id":"new"}`))
			}
			if failure != "valid" && failure != "unindexed early generation" {
				if err := s.db.Update(func(tx *bolt.Tx) error {
					meta := tx.Bucket(metaBucket)
					switch failure {
					case "split index":
						return tx.Bucket(taskDirectory).SetSequence(2)
					case "missing delta":
						return meta.Delete(taskDeltaKey)
					case "damaged delta":
						raw := bytes.Clone(meta.Get(taskDeltaKey))
						raw[len(raw)-1] ^= 1
						return meta.Put(taskDeltaKey, raw)
					case "missing tail":
						return meta.Delete(taskTailKey)
					case "damaged tail":
						raw := bytes.Clone(meta.Get(taskTailKey))
						raw[len(raw)-1] ^= 1
						return meta.Put(taskTailKey, raw)
					default:
						// A write outside the indexed transaction invalidates
						// the tail summary, without changing the generation.
						return meta.Put([]byte("test-untracked-write"), []byte("1"))
					}
				}); err != nil {
					t.Fatal(err)
				}
			}
			path, policy, scope := s.db.Path(), s.policy, s.scope
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			reader, err := Open(path, policy, scope, true)
			if err != nil {
				t.Fatal(err)
			}
			report, preflightErr := refundCheckpointFixtureMetadata(reader, 1, 2, 1)
			if err := reader.Close(); err != nil {
				t.Fatal(err)
			}
			if failure == "valid" {
				if preflightErr != nil || report.DeltaSHA == "" || report.TailRuns != 1 {
					t.Fatalf("verified fixture rejected: %+v %v", report, preflightErr)
				}
			} else if preflightErr == nil {
				t.Fatalf("unsuitable fixture accepted: %+v", report)
			}
			if failure == "unindexed early generation" && (report.Generation != 1 || report.DirectoryPresent || report.BlocksPresent || report.DeltaBytes != 0 || report.TailBytes != 0) {
				t.Fatalf("wrong metadata for unindexed fixture: %+v", report)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("preflight changed the fixture: %v", err)
			}
		})
	}
}
