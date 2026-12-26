package livefeed

import (
	"bytes"
	"encoding/json"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// This is a disposable receiver-local index. No original receipt, body,
// producer identity, manifest checksum or visible generation depends on it.
var (
	checkpointRoot  = []byte("livefeed/preflight/v1")
	checkpointTx    = []byte("writer")
	checkpointEpoch = []byte("epoch")
)

// A write by an older binary or an out-of-band transaction invalidates the
// index. A new namespace avoids walking/deleting a potentially large index
// on a request. This marker is not an external rollback or tamper witness.
func markCheckpointWrite(tx *bolt.Tx) error {
	root := tx.Bucket(checkpointRoot)
	if root == nil || !bytes.Equal(root.Get(checkpointTx), generationKey(uint64(tx.ID()-1))) {
		return nil
	}
	return root.Put(checkpointTx, generationKey(uint64(tx.ID())))
}

type checkpointIndex struct{ bucket *bolt.Bucket }

func openCheckpoint(tx *bolt.Tx, m *manifest, scope ingest.Scope) (checkpointIndex, error) {
	var entry checkpointIndex
	root := tx.Bucket(checkpointRoot)
	committed := tx.ID()
	if tx.Writable() {
		committed--
	}
	if root == nil || !bytes.Equal(root.Get(checkpointTx), generationKey(uint64(committed))) {
		if !tx.Writable() {
			return entry, nil
		}
		if root == nil {
			var err error
			root, err = tx.CreateBucket(checkpointRoot)
			if err != nil {
				return entry, err
			}
		}
		if err := root.Put(checkpointEpoch, generationKey(uint64(tx.ID()))); err != nil {
			return entry, err
		}
	}
	epoch := root.Get(checkpointEpoch)
	if len(epoch) != 8 {
		return entry, errCorrupt
	}
	id, err := evidence.HashValue(struct {
		Binding, Instance string
		Scope             ingest.Scope
		Epoch             []byte
	}{m.Binding, m.Instance, scope, epoch})
	if err != nil {
		return entry, err
	}
	if tx.Writable() {
		if err := root.Put(checkpointTx, generationKey(uint64(tx.ID()))); err != nil {
			return entry, err
		}
		entry.bucket, err = root.CreateBucketIfNotExists([]byte(id))
	} else {
		entry.bucket = root.Bucket([]byte(id))
	}
	return entry, err
}

func indexKey(kind, id string) []byte {
	return []byte(kind + "/" + evidence.HashBytes([]byte(id)))
}

func (i checkpointIndex) Get(kind, id string, dest any) error {
	if i.bucket == nil {
		return nil
	}
	key := indexKey(kind, id)
	data := i.bucket.Get(key)
	if data == nil {
		return nil
	}
	n := len(evidence.HashPrefix) + 64
	if len(data) <= n || len(data) > 1<<20 || evidence.HashBytes(append(key, data[n:]...)) != string(data[:n]) || json.Unmarshal(data[n:], dest) != nil {
		return errCorrupt
	}
	return nil
}

func (i checkpointIndex) Put(kind, id string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	key := indexKey(kind, id)
	digest := evidence.HashBytes(append(key, b...))
	return i.bucket.Put(key, append([]byte(digest), b...))
}

func (i checkpointIndex) load() (preflight.Checkpoint, error) {
	var state preflight.Checkpoint
	if i.bucket == nil {
		return state, nil
	}
	if err := i.Get("state", "v1", &state); err != nil {
		return state, err
	}
	if len(state.Points) == 0 || len(state.Points) > MaxSources {
		return state, errCorrupt
	}
	return state, nil
}
