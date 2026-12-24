package stream

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

// This limit bounds additional work if a changed relation joins a very large
// graph. Exceeding it only abandons the optimization, never truncates evidence.
const maxOverlapFacts = 4096

var errTaskOverlap = errors.New("cannot establish bounded refund task overlap")

type taskOverlap struct {
	expected  map[string]int
	remaining int
	bytes     int
}

// Every old visible row incident to a boundary key must also occur in the
// authoritative index, exactly as often and byte for byte. An event ID alone
// would incorrectly collapse distinct, potentially conflicting observations.
func (o *taskOverlap) visit(raw []byte) (bool, error) {
	if len(raw) == 0 || len(raw) > maxBlockBytes-o.bytes {
		return false, errTaskOverlap
	}
	o.bytes += len(raw)
	count, found := o.expected[string(raw)]
	if !found {
		return false, nil
	}
	if count == 0 {
		return false, errTaskOverlap
	}
	o.expected[string(raw)] = count - 1
	o.remaining--
	return true, nil
}

// An old visible component is closed over unchanged identities. Its only
// possible outgoing edges are identities also used by a newly committed
// observation. Start from all of them. Previously disconnected old facts
// reached through a new bridge are followed by the ordinary event traversal.
func (d *taskDelta) extend(ctx context.Context, tx *bolt.Tx, positions map[runKey]int, at time.Time, graph *components, root int, rows []candidateRow) ([]candidateRow, bool) {
	overlap := taskOverlap{expected: make(map[string]int)}
	for _, row := range rows {
		if row.overlap != nil {
			overlap.expected[string(row.overlap)]++
			overlap.remaining++
		}
	}
	if overlap.remaining == 0 || overlap.remaining > maxOverlapFacts {
		return nil, false
	}
	walk := taskWalk{seenKeys: make(map[relationKey]bool, len(graph.owners)), overlap: &overlap}
	for key, owner := range graph.owners {
		if graph.root(owner) != root {
			continue
		}
		walk.seenKeys[key] = true
		if _, changed := d.keys[key]; changed {
			walk.queue = append(walk.queue, key)
		}
	}
	slices.SortFunc(walk.queue, func(a, b relationKey) int { return bytes.Compare(a[:], b[:]) })
	_, err := walk.read(ctx, tx, positions, at, func(pos int, fact ingest.Observation) {
		rows = append(rows, candidateRow{fact: fact, pos: pos})
	})
	if err != nil || overlap.remaining != 0 {
		return nil, false
	}
	return rows, true
}
