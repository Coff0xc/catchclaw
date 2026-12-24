package stream

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func TestTaskDeltaRequiresContinuousCoverage(t *testing.T) {
	for _, failure := range []string{"untracked writer", "missing", "damaged", "duplicate keys", "overflow", "split generations"} {
		t.Run(failure, func(t *testing.T) {
			db, err := bolt.Open(filepath.Join(t.TempDir(), "delta.db"), 0o600, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			s := &Store{db: db}
			if err := db.Update(func(tx *bolt.Tx) error {
				for _, name := range [][]byte{metaBucket, factBucket, taskDirectory, taskBlocks} {
					bucket, err := tx.CreateBucket(name)
					if err != nil {
						return err
					}
					if err := bucket.SetSequence(7); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			appendKeys := func(refs ...relationKey) {
				t.Helper()
				if err := db.Update(func(tx *bolt.Tx) error {
					delta := loadDelta(tx, nil)
					delta.add(refs)
					if _, err := tx.Bucket(metaBucket).NextSequence(); err != nil {
						return err
					}
					return delta.publish(tx)
				}); err != nil {
					t.Fatal(err)
				}
			}
			read := func() *taskDelta {
				t.Helper()
				var d *taskDelta
				if err := db.View(func(tx *bolt.Tx) error {
					d = s.currentDelta(tx)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				return d
			}

			task, txn := relation('t', "A"), relation('x', "B")
			appendKeys(task, task)
			before := read()
			if before == nil || before.base != 7 || before.through != 8 || !before.touches([]relationKey{task}) {
				t.Fatal("missing initial change")
			}
			appendKeys(txn)
			after := read()
			if after == nil || after.through != 9 || len(after.keys) != 2 || before.touches([]relationKey{txn}) {
				t.Fatal("change set was lost or mutated under an earlier reader")
			}
			if failure == "overflow" {
				keys := make([]relationKey, maxDeltaKeys+1)
				for i := range keys {
					binary.BigEndian.PutUint64(keys[i][:], uint64(i))
				}
				appendKeys(keys...)
			} else if err := db.Update(func(tx *bolt.Tx) error {
				meta := tx.Bucket(metaBucket)
				switch failure {
				case "missing":
					return meta.Delete(taskDeltaKey)
				case "damaged":
					raw := bytes.Clone(meta.Get(taskDeltaKey))
					raw[16] ^= 1
					return meta.Put(taskDeltaKey, raw)
				case "duplicate keys":
					raw := bytes.Clone(meta.Get(taskDeltaKey))
					copy(raw[16+sha256.Size:], raw[16:16+sha256.Size])
					stop := len(raw) - sha256.Size
					hash := sha256.Sum256(raw[:stop])
					copy(raw[stop:], hash[:])
					return meta.Put(taskDeltaKey, raw)
				case "split generations":
					return tx.Bucket(taskDirectory).SetSequence(8)
				default:
					_, err := meta.NextSequence()
					return err
				}
			}); err != nil {
				t.Fatal(err)
			}

			if read() != nil {
				t.Fatal("accepted incomplete coverage despite an existing memory cache")
			}
			appendKeys(task)
			if read() != nil {
				t.Fatal("a later write incorrectly repaired a missing interval")
			}
			if _, err := s.PreloadTaskIndex(t.Context(), 1<<20); err == nil {
				t.Fatal("preloaded an incomplete generation")
			}
			report, err := s.BuildTaskIndex(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if restored := read(); restored == nil || restored.base != report.Generation || len(restored.keys) != 0 {
				t.Fatal("successful rebuild did not reset coverage")
			}
		})
	}
}
