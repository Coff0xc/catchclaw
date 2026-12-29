package livefeed

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// seekBefore returns the predecessor of an exclusive bound. Timestamp bounds
// end with 0xff, after every version at that timestamp.
func seekBefore(cursor *bolt.Cursor, bound []byte) ([]byte, []byte) {
	if k, _ := cursor.Seek(bound); k == nil {
		return cursor.Last()
	}
	return cursor.Prev()
}

const assetVersionKeyLen = 24 + 8 + assetRowDigestLen

type validatedAssetVersion struct {
	asset                assetgraph.Asset
	rowBytes             int
	sequence, generation uint64
}

// Validate each selected version against its original receipt metadata, not
// merely the checksummed derived row. Historical and current reads share
// this boundary.
func validateAssetVersion(versions *bolt.Bucket, k, v []byte, id, source string, policy ingest.Policy, page *AssetPage) (validatedAssetVersion, error) {
	const valuePrefixLen = assetRowDigestLen + assetRowSequenceLen
	if len(k) != assetVersionKeyLen || len(v) <= valuePrefixLen || len(v) > valuePrefixLen+assetRowLimit ||
		evidence.HashBytes(append(bytes.Clone(k), v[assetRowDigestLen:]...)) != string(v[:assetRowDigestLen]) {
		return validatedAssetVersion{}, errCorrupt
	}
	var a assetgraph.Asset
	generation := binary.BigEndian.Uint64(k[24:32])
	if json.Unmarshal(v[valuePrefixLen:], &a) != nil || a.AssetID != id || a.SourceID != source ||
		a.TenantID != policy.TenantID || a.Region != policy.Region || a.Scope != page.Scope || a.NativeID == "" ||
		a.Trust != "reported" || !evidence.IsHash(a.SourceRunID) || !evidence.IsHash(a.ObservationID) ||
		generation == 0 || generation > page.Generation || !bytes.Equal(assetVersionKey(a, generation), k) ||
		a.ObservedAt.IsZero() || a.ReceivedAt.IsZero() || a.ObservedAt.After(page.At) ||
		a.ObservedAt.After(a.ReceivedAt) || a.ReceivedAt.After(page.CapturedAt) {
		return validatedAssetVersion{}, errCorrupt
	}
	boundID, err := assetgraph.AssetIdentity(policy.TenantID, policy.Region, page.Scope, source, a.NativeID)
	if err != nil || boundID != id {
		return validatedAssetVersion{}, errCorrupt
	}
	sequence := binary.BigEndian.Uint64(v[assetRowDigestLen:valuePrefixLen])
	// Both the current manifest and the verified index checkpoint bound
	// receipt visibility. A valid old receipt cannot justify a remaining
	// derived row beyond the current source's accepted/indexed head.
	found := false
	for _, coverage := range page.Sources {
		if coverage.SourceID == source {
			if sequence == 0 || sequence > coverage.LastSequence || sequence > coverage.IndexedThrough {
				return validatedAssetVersion{}, errCorrupt
			}
			found = true
			break
		}
	}
	if !found {
		return validatedAssetVersion{}, errCorrupt
	}
	receipt, err := readRecord(versions.Tx(), source, sequence)
	if err != nil || receipt.Generation != generation || receipt.RunID != a.SourceRunID || !receipt.ReceivedAt.Equal(a.ReceivedAt) {
		return validatedAssetVersion{}, errCorrupt
	}
	return validatedAssetVersion{asset: a, rowBytes: len(v) - assetRowSequenceLen, sequence: sequence, generation: generation}, nil
}

func versionAt(ctx context.Context, versions *bolt.Bucket, id, source string, policy ingest.Policy, page *AssetPage, budget *int) (assetgraph.Asset, int, bool, error) {
	cursor := versions.Cursor()
	k, v := seekBefore(cursor, append(timeKey(page.At), 0xff))
	for k != nil {
		if err := ctx.Err(); err != nil {
			return assetgraph.Asset{}, 0, true, err
		}
		if *budget == 0 {
			return assetgraph.Asset{}, 0, false, nil
		}
		*budget--
		row, err := validateAssetVersion(versions, k, v, id, source, policy, page)
		if err != nil {
			return assetgraph.Asset{}, 0, true, err
		}
		if !row.asset.ReceivedAt.After(page.KnownAt) {
			// The private sequence does not change the existing page payload budget.
			return row.asset, row.rowBytes, true, nil
		}
		// Skip all later-known observations with this exact effective time.
		bound := append(bytes.Clone(k[:12]), timeKey(page.KnownAt)...)
		k, v = seekBefore(cursor, append(bound, 0xff))
	}
	return assetgraph.Asset{}, 0, true, nil
}

func (i assetIndex) readPage(ctx context.Context, policy ingest.Policy, query AssetQuery, page *AssetPage) error {
	if i.bucket == nil {
		return nil
	}
	rows := i.bucket.Bucket(assetRows)
	if rows == nil {
		return errCorrupt
	}
	type sourceCursor struct {
		source     string
		rows       *bolt.Bucket
		cursor     *bolt.Cursor
		key, value []byte
	}
	var cursors []sourceCursor
	for _, source := range page.Sources {
		if !source.Active || source.Gap || source.LastSequence == 0 || !source.KnownCoverage {
			continue
		}
		sourceRows := rows.Bucket([]byte(source.SourceID))
		if sourceRows == nil {
			continue // an authorized receipt may contain zero assets
		}
		cursor := sourceRows.Cursor()
		k, v := cursor.First()
		if query.AfterID != "" {
			k, v = cursor.Seek([]byte(query.AfterID))
			if string(k) == query.AfterID {
				k, v = cursor.Next()
			}
		}
		if k != nil {
			cursors = append(cursors, sourceCursor{source.SourceID, sourceRows, cursor, k, v})
		}
	}
	last := query.AfterID
	historyBudget := assetHistoryScanLimit
	var scanned, size int
	for len(cursors) != 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(page.Assets) >= query.Limit || scanned >= assetPageScanLimit {
			if len(page.Assets) == 0 {
				page.QueryBudgetExceeded, page.Complete = true, false
			} else {
				page.NextAfter = last
			}
			return nil
		}
		pick := 0
		for j := 1; j < len(cursors); j++ {
			order := bytes.Compare(cursors[j].key, cursors[pick].key)
			if order == 0 {
				return errCorrupt
			}
			if order < 0 {
				pick = j
			}
		}
		// Merge only currently active source buckets. Revoked source asset IDs
		// cannot appear in results or in a pagination continuation.
		current := &cursors[pick]
		id := string(current.key)
		row := current.rows.Bucket(current.key)
		if current.value != nil || row == nil || !evidence.IsHash(id) ||
			string(row.Get(assetSource)) != current.source {
			return errCorrupt
		}
		versions := row.Bucket(assetVersions)
		if versions == nil {
			return errCorrupt
		}
		asset, rowBytes, complete, err := versionAt(ctx, versions, id, current.source, policy, page, &historyBudget)
		if err != nil {
			return err
		}
		if !complete {
			page.QueryBudgetExceeded = true
			page.Complete = false
			return nil
		}
		if asset.AssetID != "" {
			if size+rowBytes > assetPageBytes {
				page.NextAfter = last
				return nil
			}
			page.Assets = append(page.Assets, asset)
			size += rowBytes
			last = id
		}
		scanned++
		current.key, current.value = current.cursor.Next()
		if current.key == nil {
			cursors = append(cursors[:pick], cursors[pick+1:]...)
		}
	}
	return nil
}

// The first indexed receipt is needed to state whether a source had any
// receiver-known coverage at the requested historical cutoff.
func firstKnown(point assetPoint, knownAt time.Time) bool {
	return !point.FirstReceivedAt.IsZero() && !point.FirstReceivedAt.After(knownAt)
}
