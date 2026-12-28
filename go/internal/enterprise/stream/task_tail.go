package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

const maxTailRuns = 64

var taskTailKey = []byte("refund-task-runs/v1")

type tailRun struct {
	key  runKey
	hash [sha256.Size]byte
}

// The optional run summaries belong to exactly one database transaction.
// An intervening untracked write invalidates them, even if it did not advance
// the stream generation. No summary means the regular boundary walk is used.
func pendingDelta(tx *bolt.Tx) *taskDelta {
	d := loadDelta(tx, nil)
	if d == nil {
		return nil
	}
	if d.base == d.through {
		d.runs = []tailRun{}
	} else {
		d.runs = d.readRuns(tx, tx.ID()-1)
	}
	return d
}

func (d *taskDelta) publishTail(tx *bolt.Tx, digest [sha256.Size]byte) error {
	meta := tx.Bucket(metaBucket)
	if d.runs == nil || tx.ID() <= 0 {
		return meta.Delete(taskTailKey)
	}
	raw := make([]byte, 8, 8+(2*len(d.runs)+2)*sha256.Size)
	binary.BigEndian.PutUint64(raw, uint64(tx.ID()))
	raw = append(raw, digest[:]...)
	for _, item := range d.runs {
		raw = append(raw, item.key[:]...)
		raw = append(raw, item.hash[:]...)
	}
	check := sha256.Sum256(raw)
	return meta.Put(taskTailKey, append(raw, check[:]...))
}

func (d *taskDelta) readRuns(tx *bolt.Tx, token int) []tailRun {
	const pair = 2 * sha256.Size
	const header = 8 + sha256.Size
	const overhead = header + sha256.Size
	raw := tx.Bucket(metaBucket).Get(taskTailKey)
	if token <= 0 || len(raw) < overhead || len(raw) > overhead+pair*maxTailRuns || (len(raw)-overhead)%pair != 0 ||
		binary.BigEndian.Uint64(raw) != uint64(token) || !bytes.Equal(raw[8:header], d.digest[:]) {
		return nil
	}
	stop := len(raw) - sha256.Size
	check := sha256.Sum256(raw[:stop])
	if !bytes.Equal(raw[stop:], check[:]) {
		return nil
	}
	runs := make([]tailRun, 0, (len(raw)-overhead)/pair)
	for i := header; i < stop; i += pair {
		runs = append(runs, tailRun{runKey(raw[i : i+sha256.Size]), [sha256.Size]byte(raw[i+sha256.Size : i+pair])})
	}
	return runs
}

// A tail is owned by one visible directory (transaction, generation and
// knowledge cutoff). Only immutable, decoded rows survive the read. Each
// query still applies its own event cutoff and checks its own graph boundary.
type tailSnapshot struct {
	digest [sha256.Size]byte
	known  map[runKey]bool
	rows   []tailFact
}

type tailFact struct {
	fact ingest.Observation
	pos  int
	refs []relationKey
}

// The ordinary and optional physical readers share the same checks. A nil
// relation list with a true result is an observation after the event cutoff.
func (d *taskDelta) decodeTailFact(raw []byte, expected string, pos int, at *time.Time) (tailFact, bool) {
	var fact ingest.Observation
	if json.Unmarshal(raw, &fact) != nil || fact.SourceRunID != expected {
		return tailFact{}, false
	}
	if at != nil && fact.ObservedAt != nil && fact.ObservedAt.After(*at) {
		return tailFact{}, true
	}
	refs, err := relationships(fact)
	if err != nil || len(refs) == 0 {
		return tailFact{}, false
	}
	for _, ref := range refs {
		if _, ok := d.keys[ref]; !ok {
			return tailFact{}, false
		}
	}
	return tailFact{fact, pos, refs}, true
}

func (v *runSnapshot) verifiedTail(ctx context.Context, tx *bolt.Tx, d *taskDelta, timing *QueryTiming) *tailSnapshot {
	if ctx.Err() != nil || d == nil || v.transaction != tx.ID() || v.generation != d.through {
		return nil
	}
	wait := time.Now()
	v.tailMu.Lock()
	defer v.tailMu.Unlock()
	if timing != nil {
		timing.TailWait = time.Since(wait)
	}
	if ctx.Err() != nil {
		return nil
	}
	if v.tail != nil && v.tail.digest == d.digest {
		if timing != nil {
			timing.TailState = "reuse"
		}
		return v.tail
	}
	start := time.Now()
	tail := &tailSnapshot{digest: d.digest}
	tail.known = d.scanTail(ctx, tx, v.positions, nil, func(item tailFact) {
		tail.rows = append(tail.rows, item)
	})
	if timing != nil {
		timing.TailRead = time.Since(start)
		timing.TailState = "load"
	}
	if tail.known == nil || ctx.Err() != nil {
		return nil
	}
	v.tail = tail
	return tail
}

// The ordinary reader applies the event cutoff as rows arrive, without a
// shared lock or retained snapshot. Only opt-in reads keep all verified
// rows at the knowledge cutoff and apply event-time filtering later.
func (d *taskDelta) scanTail(ctx context.Context, tx *bolt.Tx, positions map[runKey]int, at *time.Time, add func(tailFact)) map[runKey]bool {
	runs := d.readRuns(tx, tx.ID())
	if len(runs) == 0 {
		return nil
	}
	known := make(map[runKey]bool, len(runs))
	cursor := tx.Bucket(factBucket).Cursor()
	size, count := 0, 0
	for _, run := range runs {
		if known[run.key] {
			return nil
		}
		known[run.key] = true
		pos, visible := positions[run.key]
		if !visible {
			continue
		}
		h := sha256.New()
		expected := evidence.HashPrefix + hex.EncodeToString(run.key[:])
		for key, raw := cursor.Seek(run.key[:]); bytes.HasPrefix(key, run.key[:]); key, raw = cursor.Next() {
			if ctx.Err() != nil || len(key) != len(factKey{}) || count >= maxOverlapFacts || len(raw) > maxBlockBytes-size {
				return nil
			}
			size += len(raw)
			count++
			_, _ = h.Write(raw)
			item, ok := d.decodeTailFact(raw, expected, pos, at)
			if !ok {
				return nil
			}
			if len(item.refs) != 0 {
				add(item)
			}
		}
		if !bytes.Equal(h.Sum(nil), run.hash[:]) {
			return nil
		}
	}
	return known
}

// The old visible component is represented as a single node. Add the new
// visible facts and check whether any reachable edge can leave this union.
// A connection to another old component requires an ordinary event walk.
func (d *taskDelta) readTail(ctx context.Context, tx *bolt.Tx, visible *runSnapshot, at time.Time, old *components, root int, rows []candidateRow, timing *QueryTiming, reuse bool) ([]candidateRow, bool) {
	var tail *tailSnapshot
	if reuse {
		tail = visible.verifiedTail(ctx, tx, d, timing)
		if tail == nil {
			return nil, false
		}
		if timing != nil {
			start := time.Now()
			defer func() { timing.TailCheck = time.Since(start) }()
		}
	}
	graph := components{owners: make(map[relationKey]int, len(old.owners)), parent: []int{-1}}
	for key, owner := range old.owners {
		if old.root(owner) == root {
			graph.owners[key] = 0
		}
	}
	var added []candidateRow
	add := func(item tailFact) {
		graph.add(item.refs)
		added = append(added, candidateRow{fact: item.fact, pos: item.pos})
	}
	var known map[runKey]bool
	packedRead := false
	if tail == nil {
		start := timing.start()
		// Verification is complete before the first packed row can reach the
		// graph. A rejected pack therefore cannot contaminate the original scan.
		var packed []tailFact
		packed, known = d.readPackedTail(ctx, tx, visible.positions, &at)
		if known != nil {
			packedRead = true
			for _, item := range packed {
				if ctx.Err() != nil {
					return nil, false
				}
				add(item)
			}
		} else {
			known = d.scanTail(ctx, tx, visible.positions, &at, add)
		}
		if timing != nil {
			timing.TailScan = time.Since(start)
		}
		if known == nil {
			return nil, false
		}
	} else {
		known = tail.known
		for _, item := range tail.rows {
			if ctx.Err() != nil {
				return nil, false
			}
			if item.fact.ObservedAt == nil || !item.fact.ObservedAt.After(at) {
				add(item)
			}
		}
	}
	if !reuse && timing != nil {
		start := time.Now()
		defer func() { timing.TailBoundary = time.Since(start) }()
	}
	main := graph.root(0)
	index := tx.Bucket(joinBucket).Cursor()
	for key, owner := range graph.owners {
		if owner == 0 || graph.root(owner) != main {
			continue
		}
		posting, _ := index.Seek(key[:])
		if !bytes.HasPrefix(posting, key[:]) {
			return nil, false
		}
		for ; bytes.HasPrefix(posting, key[:]); posting, _ = index.Next() {
			if ctx.Err() != nil || len(posting) != len(key)+len(factKey{}) || !known[runKey(posting[len(key):len(key)+len(runKey{})])] {
				return nil, false
			}
		}
	}
	for i, row := range added {
		if graph.root(i+1) == main {
			rows = append(rows, row)
		}
	}
	// Record a successful packed path only after both independent content
	// verification and the original graph boundary proof have passed.
	if packedRead && timing != nil {
		timing.TailPackState = "read"
	}
	return rows, true
}
