package livefeed

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

const (
	correlationSegmentBatches = 128
	correlationSegmentBytes   = 4 << 20
	correlationSegmentRecords = 2048
	correlationQueryRecords   = 16384
	correlationQueryBytes     = 16 << 20
)

var (
	correlationRoot       = []byte("livefeed/correlation/v1")
	correlationMarker     = []byte("writer")
	correlationEpoch      = []byte("epoch")
	correlationReceipts   = []byte("prefixes")
	correlationRows       = []byte("observations")
	correlationIdentities = []byte("identities")
)

type correlationPoint struct {
	Sequence        uint64
	Generation      uint64
	GrantGeneration uint64
	ReceivedAt      time.Time
	// Each prefix stores whether any receipt up through that sequence
	// failed domain coverage or sampled its invocations.
	Incomplete         bool
	Sampled            bool
	InvalidObservation bool
}

type correlationIndex struct{ bucket *bolt.Bucket }

func markCorrelationWrite(tx *bolt.Tx) error {
	root := tx.Bucket(correlationRoot)
	if root == nil || !bytes.Equal(root.Get(correlationMarker), generationKey(uint64(tx.ID()-1))) {
		return nil
	}
	return root.Put(correlationMarker, generationKey(uint64(tx.ID())))
}

func openCorrelationIndex(tx *bolt.Tx, m *manifest, source string) (correlationIndex, error) {
	root := tx.Bucket(correlationRoot)
	committed := tx.ID()
	if tx.Writable() {
		committed--
	}
	valid := root != nil && (bytes.Equal(root.Get(correlationMarker), generationKey(uint64(committed))) ||
		tx.Writable() && bytes.Equal(root.Get(correlationMarker), generationKey(uint64(tx.ID()))))
	if !valid {
		if !tx.Writable() {
			return correlationIndex{}, nil
		}
		if root == nil {
			var err error
			root, err = tx.CreateBucket(correlationRoot)
			if err != nil {
				return correlationIndex{}, err
			}
		}
		if err := root.Put(correlationEpoch, generationKey(uint64(tx.ID()))); err != nil {
			return correlationIndex{}, err
		}
	}
	epoch := root.Get(correlationEpoch)
	if len(epoch) != 8 {
		return correlationIndex{}, errCorrupt
	}
	id, err := evidence.HashValue(struct {
		Binding, Instance, Source string
		Epoch                     []byte
	}{m.Binding, m.Instance, source, epoch})
	if err != nil {
		return correlationIndex{}, err
	}
	if !tx.Writable() {
		return correlationIndex{root.Bucket([]byte(id))}, nil
	}
	if err := root.Put(correlationMarker, generationKey(uint64(tx.ID()))); err != nil {
		return correlationIndex{}, err
	}
	bucket, err := root.CreateBucketIfNotExists([]byte(id))
	if err != nil {
		return correlationIndex{}, err
	}
	for _, name := range [][]byte{correlationReceipts, correlationRows, correlationIdentities} {
		if _, err := bucket.CreateBucketIfNotExists(name); err != nil {
			return correlationIndex{}, err
		}
	}
	return correlationIndex{bucket}, nil
}

func (i correlationIndex) load(p *progress) (correlationPoint, error) {
	if i.bucket == nil {
		return correlationPoint{}, nil
	}
	for _, name := range [][]byte{correlationReceipts, correlationRows, correlationIdentities} {
		if i.bucket.Bucket(name) == nil {
			return correlationPoint{}, errCorrupt
		}
	}
	var point correlationPoint
	if err := checkpointIndex(i).Get("correlation", "state", &point); err != nil {
		return correlationPoint{}, err
	}
	if point.Sequence == 0 || point.Sequence > p.Sequence || point.Generation == 0 || point.Generation > p.LastReceipt ||
		point.GrantGeneration == 0 || point.GrantGeneration > p.GrantGeneration || point.ReceivedAt.IsZero() ||
		point.ReceivedAt.After(p.ReceivedAt) || point.Sequence == p.Sequence &&
		(point.Generation != p.LastReceipt || !point.ReceivedAt.Equal(p.ReceivedAt)) {
		return correlationPoint{}, errCorrupt
	}
	return point, nil
}

func correlationReceiptKey(point correlationPoint) []byte {
	return binary.BigEndian.AppendUint64(timeKey(point.ReceivedAt), point.Sequence)
}

func correlationObservationKey(row crossplatform.ProjectedObservation) []byte {
	key := append(timeKey(row.Citation.At), timeKey(row.Citation.KnownAt)...)
	key = binary.BigEndian.AppendUint64(key, row.Citation.Sequence)
	key = binary.BigEndian.AppendUint32(key, row.Ordinal)
	return append(key, []byte(row.Citation.ObservationRef)...)
}

func checkedIndexPut(b *bolt.Bucket, key []byte, value any) error {
	if b.Get(key) != nil {
		return errCorrupt
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > MaxSnapshotBytes {
		return errCorrupt
	}
	digest := evidence.HashBytes(append(bytes.Clone(key), raw...))
	return b.Put(key, append([]byte(digest), raw...))
}

func checkedIndexDecode(key, value []byte, dest any) error {
	const digestLen = len(evidence.HashPrefix) + 64
	if len(value) <= digestLen || len(value) > MaxSnapshotBytes+digestLen ||
		evidence.HashBytes(append(bytes.Clone(key), value[digestLen:]...)) != string(value[:digestLen]) ||
		json.Unmarshal(value[digestLen:], dest) != nil {
		return errCorrupt
	}
	return nil
}

func (i correlationIndex) apply(ctx context.Context, r record, received runtimeview.ReceivedBatch, point *correlationPoint) error {
	complete, sampled, invalid := crossplatform.ReceiptQuality(received)
	identities := i.bucket.Bucket(correlationIdentities)
	rows := i.bucket.Bucket(correlationRows)
	for ordinal, o := range received.Batch.Observations {
		if err := ctx.Err(); err != nil {
			return err
		}
		if o.ObservedAt == nil {
			continue
		}
		if old := identities.Get([]byte(o.ID)); old != nil {
			// Intake already rejects mutation of the same observation ID.
			// The index preserves its earliest accepted receipt.
			if rows.Get(old) == nil {
				return errCorrupt
			}
			continue
		}
		citation := crossplatform.Citation{Scope: o.Scope, SourceID: r.SourceID, Sequence: r.Sequence,
			SourceRunRef: r.RunID, ObservationRef: o.ID, Revision: o.Revision, At: o.ObservedAt.UTC(), KnownAt: r.ReceivedAt}
		row := crossplatform.ProjectedObservation{Observation: o, Citation: citation, Ordinal: uint32(ordinal)}
		key := correlationObservationKey(row)
		if err := checkedIndexPut(rows, key, row); err != nil {
			return err
		}
		if err := identities.Put([]byte(o.ID), key); err != nil {
			return err
		}
	}
	point.Sequence, point.Generation, point.GrantGeneration, point.ReceivedAt = r.Sequence, r.Generation, r.GrantGeneration, r.ReceivedAt
	point.Incomplete = point.Incomplete || !complete
	point.Sampled = point.Sampled || sampled
	point.InvalidObservation = point.InvalidObservation || invalid
	if err := checkedIndexPut(i.bucket.Bucket(correlationReceipts), correlationReceiptKey(*point), *point); err != nil {
		return err
	}
	return checkpointIndex(i).Put("correlation", "state", *point)
}

// prefix resolves the exact number and quality of receipts the receiver knew
// by the selected cutoff. No raw batch materialization is needed.
func (i correlationIndex) prefix(known time.Time, point correlationPoint) (crossplatform.ProjectedSource, error) {
	if i.bucket == nil || point.Sequence == 0 {
		return crossplatform.ProjectedSource{}, nil
	}
	c := i.bucket.Bucket(correlationReceipts).Cursor()
	key, value := seekBefore(c, append(timeKey(known), 0xff))
	var p correlationPoint
	var nextKey, nextValue []byte
	if key == nil {
		nextKey, nextValue = c.First()
	} else {
		if err := checkedIndexDecode(key, value, &p); err != nil {
			return crossplatform.ProjectedSource{}, err
		}
		if p.Sequence == 0 || p.Sequence > point.Sequence || p.Generation > point.Generation || p.GrantGeneration > point.GrantGeneration ||
			p.ReceivedAt.After(known) || !bytes.Equal(correlationReceiptKey(p), key) ||
			p.Sequence == point.Sequence && p != point || p.Sequence > uint64(^uint(0)>>1) {
			return crossplatform.ProjectedSource{}, errCorrupt
		}
		nextKey, nextValue = c.Next()
	}
	var nextAt time.Time
	if nextKey != nil {
		var next correlationPoint
		if err := checkedIndexDecode(nextKey, nextValue, &next); err != nil {
			return crossplatform.ProjectedSource{}, err
		}
		if next.Sequence != p.Sequence+1 || next.Sequence > point.Sequence || !next.ReceivedAt.After(known) ||
			!bytes.Equal(correlationReceiptKey(next), nextKey) {
			return crossplatform.ProjectedSource{}, errCorrupt
		}
		nextAt = next.ReceivedAt
	} else if p.Sequence != point.Sequence {
		return crossplatform.ProjectedSource{}, errCorrupt
	}
	return crossplatform.ProjectedSource{VisibleBatches: int(p.Sequence), LastReceivedAt: p.ReceivedAt,
		NextReceivedAt: nextAt, PrefixComplete: !p.Incomplete, Sampled: p.Sampled, InvalidObservation: p.InvalidObservation}, nil
}

type correlationBudget struct{ records, bytes int }

func (i correlationIndex) readRows(ctx context.Context, source ingest.Source, mapping crossplatform.MappingState, q crossplatform.Query,
	p *crossplatform.ProjectedSource, budget *correlationBudget) error {
	if i.bucket == nil || p.VisibleBatches == 0 || mapping.Status != "current" {
		return nil
	}
	cursor := i.bucket.Bucket(correlationRows).Cursor()
	start, end, known := timeKey(mapping.Current.ValidFrom), timeKey(q.At), timeKey(q.KnownAt)
	for key, value := cursor.Seek(start); key != nil; key, value = cursor.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		const keyLength = 36 + len(evidence.HashPrefix) + 64
		if len(key) != keyLength {
			return errCorrupt
		}
		if bytes.Compare(key[:12], end) > 0 {
			break
		}
		if budget.records == 0 || len(value) > budget.bytes {
			p.BudgetExceeded = true
			p.Rows = nil
			return nil
		}
		budget.records--
		budget.bytes -= len(value)
		if bytes.Compare(key[12:24], known) > 0 {
			continue
		}
		var row crossplatform.ProjectedObservation
		if err := checkedIndexDecode(key, value, &row); err != nil {
			return err
		}
		if row.Citation.SourceID != source.ID || row.Citation.Scope != source.Scope ||
			!bytes.Equal(correlationObservationKey(row), key) || row.Citation.Sequence > uint64(p.VisibleBatches) {
			return errCorrupt
		}
		p.Rows = append(p.Rows, row)
	}
	return nil
}
