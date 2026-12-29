package livefeed

import (
	"bytes"
	"context"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const AssetHistorySchema = "catchclaw.runtime-asset-history/v1"

// AssetHistoryQuery reads the reported versions of exactly one source-local
// asset. A continuation pins the original generation and both cutoffs.
type AssetHistoryQuery struct {
	Limit      int
	Before     string
	Generation uint64
	At         time.Time
	KnownAt    time.Time
}

type AssetHistoryVersion struct {
	assetgraph.Asset
	ReceiptSequence   string `json:"receipt_sequence"`
	ReceiptGeneration string `json:"receipt_generation"`
}

type AssetHistoryPage struct {
	Schema                   string                `json:"schema"`
	Scope                    ingest.Scope          `json:"scope"`
	AssetID                  string                `json:"asset_id"`
	NativeID                 string                `json:"native_id"`
	Source                   AssetSource           `json:"source"`
	Generation               uint64                `json:"generation"`
	CapturedAt               time.Time             `json:"captured_at"`
	At                       time.Time             `json:"at"`
	KnownAt                  time.Time             `json:"known_at"`
	Complete                 bool                  `json:"complete"`
	IndexReady               bool                  `json:"index_ready"`
	PendingBatches           uint64                `json:"pending_batches"`
	QueryBudgetExceeded      bool                  `json:"query_budget_exceeded"`
	ClassificationRuleDigest string                `json:"classification_rule_digest"`
	Versions                 []AssetHistoryVersion `json:"versions"`
	NextBefore               string                `json:"next_before,omitempty"`
}

// AssetHistory uses the existing asset index and original receipt lineage.
// Neither an absent row nor an absent version implies retirement.
func (s *Store) AssetHistory(ctx context.Context, ref assetgraph.RelationEndpoint, query AssetHistoryQuery) (AssetHistoryPage, error) {
	if !ref.Valid() || query.Limit < 0 || query.Limit > MaxAssetPageLimit ||
		(!query.KnownAt.IsZero() && (query.At.IsZero() || query.KnownAt.Before(query.At))) ||
		(query.Generation != 0 && (query.At.IsZero() || query.KnownAt.IsZero())) ||
		(query.Before != "" && query.Generation == 0) {
		return AssetHistoryPage{}, ErrAssetQuery
	}
	if query.Limit == 0 {
		query.Limit = 50
	}
	var before []byte
	if query.Before != "" {
		if len(query.Before) != 2*assetVersionKeyLen {
			return AssetHistoryPage{}, ErrAssetQuery
		}
		var err error
		before, err = hex.DecodeString(query.Before)
		if err != nil || hex.EncodeToString(before) != query.Before || !evidence.IsHash(string(before[32:])) {
			return AssetHistoryPage{}, ErrAssetQuery
		}
	}
	history := AssetHistoryPage{Schema: AssetHistorySchema, Scope: ref.Scope, NativeID: ref.NativeID, Versions: []AssetHistoryVersion{}}
	metadata, err := s.readAssetView(ctx, ref.Scope, AssetQuery{At: query.At, KnownAt: query.KnownAt, Generation: query.Generation},
		[]assetgraph.RelationEndpoint{ref}, func(index assetIndex, policy ingest.Policy, page *AssetPage) error {
			id, err := ref.AssetID(policy.TenantID, policy.Region)
			if err != nil {
				return errCorrupt
			}
			history.AssetID = id
			if !page.IndexReady {
				return nil
			}
			return index.readAssetHistory(ctx, ref, id, before, query.Limit, policy, page, &history)
		})
	if err != nil {
		return AssetHistoryPage{}, err
	}
	for _, source := range metadata.Sources {
		if source.SourceID == ref.SourceID {
			history.Source = source
			break
		}
	}
	if history.Source.SourceID == "" {
		return AssetHistoryPage{}, publicError(errCorrupt)
	}
	history.Generation, history.CapturedAt, history.At, history.KnownAt = metadata.Generation, metadata.CapturedAt, metadata.At, metadata.KnownAt
	history.Complete, history.IndexReady, history.PendingBatches, history.QueryBudgetExceeded =
		metadata.Complete, metadata.IndexReady, metadata.PendingBatches, metadata.QueryBudgetExceeded
	history.ClassificationRuleDigest = metadata.ClassificationRuleDigest
	return history, nil
}

func (i assetIndex) readAssetHistory(ctx context.Context, ref assetgraph.RelationEndpoint, id string, before []byte, limit int,
	policy ingest.Policy, page *AssetPage, history *AssetHistoryPage) error {
	if i.bucket == nil {
		return nil
	}
	for _, source := range page.Sources {
		if source.SourceID == ref.SourceID && (!source.Active || source.Gap || !source.KnownCoverage ||
			source.LastSequence == 0 || source.IndexedThrough != source.LastSequence) {
			return nil
		}
	}
	rows := i.bucket.Bucket(assetRows)
	if rows == nil {
		return errCorrupt
	}
	sourceRows := rows.Bucket([]byte(ref.SourceID))
	if sourceRows == nil {
		if before != nil {
			return ErrAssetQuery
		}
		return nil
	}
	row := sourceRows.Bucket([]byte(id))
	if row == nil {
		if before != nil {
			return ErrAssetQuery
		}
		return nil
	}
	versions := row.Bucket(assetVersions)
	if versions == nil || string(row.Get(assetSource)) != ref.SourceID {
		return errCorrupt
	}
	cursor := versions.Cursor()
	bound := append(timeKey(page.At), 0xff)
	if before != nil {
		// A continuation must designate an actual visible version of this
		// one asset, not an arbitrary seek bound or another asset's key.
		v := versions.Get(before)
		if v == nil || bytes.Compare(before[:12], timeKey(page.At)) > 0 ||
			bytes.Compare(before[12:24], timeKey(page.KnownAt)) > 0 {
			return ErrAssetQuery
		}
		anchor, err := validateAssetVersion(versions, before, v, id, ref.SourceID, policy, page)
		if err != nil {
			return err
		}
		if anchor.asset.NativeID != ref.NativeID {
			return errCorrupt
		}
		bound = before
	}
	k, v := seekBefore(cursor, bound)
	budget, size := assetHistoryScanLimit, 0
	if before != nil {
		budget--
	}
	var last []byte
	for k != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		if budget == 0 {
			history.Versions = []AssetHistoryVersion{}
			page.QueryBudgetExceeded, page.Complete = true, false
			return nil
		}
		budget--
		version, err := validateAssetVersion(versions, k, v, id, ref.SourceID, policy, page)
		if err != nil {
			return err
		}
		if version.asset.NativeID != ref.NativeID {
			return errCorrupt
		}
		if version.asset.ReceivedAt.After(page.KnownAt) {
			// Skip all later-known observations at this effective time.
			bound := append(bytes.Clone(k[:12]), timeKey(page.KnownAt)...)
			k, v = seekBefore(cursor, append(bound, 0xff))
			continue
		}
		// Account for the extra decimal receipt fields in the history wire
		// representation. Return a continuation only if another visible
		// version exists within both cutoffs.
		const historyReceiptBytes = 128
		if len(history.Versions) >= limit || size+version.rowBytes+historyReceiptBytes > assetPageBytes {
			history.NextBefore = hex.EncodeToString(last)
			return nil
		}
		history.Versions = append(history.Versions, AssetHistoryVersion{
			Asset:             version.asset,
			ReceiptSequence:   strconv.FormatUint(version.sequence, 10),
			ReceiptGeneration: strconv.FormatUint(version.generation, 10),
		})
		size += version.rowBytes + historyReceiptBytes
		last = bytes.Clone(k)
		k, v = cursor.Prev()
	}
	return nil
}
