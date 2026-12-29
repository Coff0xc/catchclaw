package stream

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

// Every included clock was checked against its original header. In this
// transaction the same prefix is visible from the last included clock up to,
// but not including, the next clock. Gaps and event time are independent.
func (v *runSnapshot) coversClock(cutoff [12]byte) bool {
	if v.nextClock != ([12]byte{}) && bytes.Compare(cutoff[:], v.nextClock[:]) >= 0 {
		return false
	}
	if len(v.batches) == 0 {
		return true
	}
	last := sortableTime(availableAt(v.batches[len(v.batches)-1].Run))
	return bytes.Compare(cutoff[:], last[:]) >= 0
}

// Only these short-lived references point into the read transaction.
// Neither keys nor encoded values enter the shared run snapshot.
type clockHeader struct{ key, raw []byte }

func (s *Store) readDynamicRuns(ctx context.Context, tx *bolt.Tx, generation uint64, cutoff [12]byte, timing *QueryTiming, preferDense bool) (*runSnapshot, error) {
	// Avoid a second pass for small stores. Bound temporary storage even
	// when the generation includes many gaps or the clock is inconsistent.
	if generation < 128 || generation > maxBufferedHeaders {
		return s.readVisibleRuns(ctx, tx, generation, cutoff)
	}
	runs, times := tx.Bucket(runsBucket), tx.Bucket(timeBucket)
	if runs == nil || times == nil {
		return nil, fmt.Errorf("missing refund sources or clock")
	}
	visible := &runSnapshot{transaction: tx.ID(), generation: generation, cutoff: cutoff}
	var entries []clockHeader
	clockStart := timing.start()
	clock := times.Cursor()
	for key, _ := clock.First(); key != nil; key, _ = clock.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(key) != len(cutoff)+len(runKey{}) || len(entries) >= maxBufferedHeaders {
			// The sequential reader also reports any earlier header error
			// before a malformed clock entry.
			return s.readVisibleRuns(ctx, tx, generation, cutoff)
		}
		if bytes.Compare(key[:len(cutoff)], cutoff[:]) > 0 {
			copy(visible.nextClock[:], key[:len(cutoff)])
			break
		}
		entries = append(entries, clockHeader{key: key})
	}
	if timing != nil {
		timing.SourceClockPrefix = time.Since(clockStart)
	}
	// Generation is only a density hint. Sparse cutoffs use exact seeks.
	// The prepared layout has a verified original header count. It changes
	// only the density threshold for the physically rebuilt original trees.
	// A sorted permutation changes fetch order, never evidence or error order.
	count, prepared := sourceHeaderLayoutCount(tx, generation)
	preparedDense := prepared && len(entries) >= 128 && 2*len(entries) >= count
	ordinaryDense := len(entries) >= 1024 && uint64(2*len(entries)) >= generation
	requestedDense := preferDense && len(entries) >= 128 && uint64(2*len(entries)) >= generation
	dense := preparedDense || ordinaryDense || requestedDense
	if timing != nil {
		timing.SourceHeaderOrder = "targeted"
		if preparedDense {
			timing.SourceHeaderOrder = "prepared_dense"
		} else if ordinaryDense {
			timing.SourceHeaderOrder = "dense"
		} else if requestedDense {
			timing.SourceHeaderOrder = "requested_dense"
		}
	}
	cursor := runs.Cursor()
	if dense {
		order := make([]int, len(entries))
		for i := range order {
			order[i] = i
		}
		slices.SortFunc(order, func(a, b int) int {
			return bytes.Compare(entries[a].key[len(cutoff):], entries[b].key[len(cutoff):])
		})
		lookupStart := timing.start()
		for i, j := range order {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			want := entries[j].key[len(cutoff):]
			var key, raw []byte
			if i != 0 {
				key, raw = cursor.Next()
				if timing != nil {
					timing.SourceHeaderNext++
				}
			}
			if !bytes.Equal(key, want) {
				key, raw = cursor.Seek(want)
				if timing != nil {
					timing.SourceHeaderSeeks++
				}
			}
			if bytes.Equal(key, want) {
				entries[j].raw = raw
			}
		}
		if timing != nil {
			timing.SourceHeaderLookup = time.Since(lookupStart)
		}
	}
	formats := s.runFormats()
	visible.positions = make(map[runKey]int, len(entries))
	if len(entries) > 0 {
		visible.batches = make([]ingest.Batch, 0, len(entries))
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !dense {
			lookupStart := timing.start()
			want := entry.key[len(cutoff):]
			key, raw := cursor.Seek(want)
			if timing != nil {
				timing.SourceHeaderSeeks++
			}
			if bytes.Equal(key, want) {
				entry.raw = raw
			}
			if timing != nil {
				timing.SourceHeaderLookup += time.Since(lookupStart)
			}
		}
		decodeStart := timing.start()
		err := s.appendHeader(visible, formats, entry.key, entry.raw)
		if timing != nil {
			timing.SourceHeaderDecode += time.Since(decodeStart)
		}
		if err != nil {
			return nil, err
		}
	}
	return visible, nil
}
