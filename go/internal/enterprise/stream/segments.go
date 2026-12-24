package stream

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"

	bolt "go.etcd.io/bbolt"
)

// Pack adjacent task components in task-hash order, independent of query
// order. Each value occupies contiguous database pages. A single-task lookup
// touches and authenticates only its own compressed slice of those pages.
const segmentTarget = 2 << 20

type chunk struct {
	tasks        []relationKey
	offset, size int
}

type segmentWriter struct {
	directory, blocks *bolt.Bucket
	data              []byte
	chunks            []chunk
}

func (w *segmentWriter) add(tasks []relationKey, raw []byte) error {
	if len(w.data) > 0 && len(w.data)+len(raw) > segmentTarget {
		if err := w.flush(); err != nil {
			return err
		}
	}
	w.chunks = append(w.chunks, chunk{tasks, len(w.data), len(raw)})
	w.data = append(w.data, raw...)
	return nil
}

func (w *segmentWriter) flush() error {
	if len(w.data) == 0 {
		return nil
	}
	id := sha256.Sum256(w.data)
	if err := w.blocks.Put(id[:], w.data); err != nil {
		return err
	}
	for _, c := range w.chunks {
		ref := id[:]
		if len(w.chunks) > 1 {
			ref = binary.BigEndian.AppendUint32(ref, uint32(c.offset))
			ref = binary.BigEndian.AppendUint32(ref, uint32(c.size))
			hash := sha256.Sum256(w.data[c.offset : c.offset+c.size])
			ref = append(ref, hash[:]...)
		}
		for _, task := range c.tasks {
			if err := w.directory.Put(task[:], ref); err != nil {
				return err
			}
		}
	}
	// bbolt owns the value bytes until commit. Never reuse their backing array.
	w.data, w.chunks = nil, nil
	return nil
}

// A one-block segment uses the original digest directly. Multi-block segments
// add a checked byte range and a separate digest for the requested block.
func blockAt(ref []byte, get func([]byte) []byte) []byte {
	const digest = sha256.Size
	if len(ref) != digest && len(ref) != 2*digest+8 {
		return nil
	}
	raw := get(ref[:digest])
	want := ref
	if len(ref) != digest {
		offset := uint64(binary.BigEndian.Uint32(ref[digest:]))
		size := uint64(binary.BigEndian.Uint32(ref[digest+4:]))
		if size == 0 || offset+size > uint64(len(raw)) {
			return nil
		}
		raw, want = raw[offset:offset+size], ref[digest+8:]
	}
	hash := sha256.Sum256(raw)
	if !bytes.Equal(hash[:], want) {
		return nil
	}
	return raw
}
