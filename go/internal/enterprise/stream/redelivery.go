package stream

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

// Check the run, original clock and observations in the same transaction.
// The fresh import time never replaces the original per-observation time.
// Compare rows in normalized order, without reading any unrelated run.
func verifyRedelivery(tx *bolt.Tx, key runKey, old []byte, batch ingest.Batch) error {
	raw, err := json.Marshal(batch.Run)
	if err != nil {
		return err
	}
	if !bytes.Equal(old, raw) {
		return fmt.Errorf("same stream batch and page carry different evidence")
	}
	clock := sortableTime(availableAt(batch.Run))
	expected := append(clock[:], key[:]...)
	found, _ := tx.Bucket(timeBucket).Cursor().Seek(expected)
	if !bytes.Equal(found, expected) {
		return fmt.Errorf("refund redelivery lacks its original source clock")
	}
	rows := tx.Bucket(factBucket).Cursor()
	id, row := rows.Seek(key[:])
	for i, obs := range batch.Observations {
		if len(id) != len(factKey{}) || !bytes.HasPrefix(id, key[:]) || binary.BigEndian.Uint64(id[len(key):]) != uint64(i) {
			return fmt.Errorf("refund redelivery lacks observation %d", i)
		}
		var original struct {
			At time.Time `json:"ingested_at"`
		}
		if err := json.Unmarshal(row, &original); err != nil || original.At.IsZero() {
			return fmt.Errorf("invalid refund observation time at %d", i)
		}
		obs.IngestedAt = original.At
		value, err := json.Marshal(obs)
		if err != nil {
			return err
		}
		if !bytes.Equal(value, row) {
			return fmt.Errorf("refund redelivery differs at observation %d", i)
		}
		id, row = rows.Next()
	}
	if bytes.HasPrefix(id, key[:]) {
		return fmt.Errorf("unexpected observation after refund redelivery")
	}
	return nil
}
