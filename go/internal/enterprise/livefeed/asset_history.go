package livefeed

import (
	"bytes"
	"context"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const AssetHistorySchema = "catchclaw.runtime-asset-history/v1"

// AssetHistoryReference identifies a row by the stable ID already returned
// by the scoped inventory, without encoding a legacy native identifier in
// an HTTP request. Every returned observation still validates its original
// native identity against that ID.
type AssetHistoryReference struct {
	Scope    ingest.Scope `json:"scope"`
	SourceID string       `json:"source_id"`
	AssetID  string       `json:"asset_id"`
}

func (r AssetHistoryReference) Valid() bool {
	return ingest.EvidenceReference(r.SourceID) && ingest.EvidenceReference(r.Scope.Environment) &&
		ingest.EvidenceReference(r.Scope.Connector) && len(r.AssetID) == assetRowDigestLen && evidence.IsHash(r.AssetID)
}

// AssetHistoryQuery reads the reported versions of exactly one source-local
// asset. A continuation pins the original generation and both cutoffs.
type AssetHistoryQuery struct {
	Limit          int
	Before         string
	Generation     uint64
	ConfigRevision uint64
	At             time.Time
	KnownAt        time.Time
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
	NativeID                 string                `json:"native_id,omitempty"`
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

const assetHistoryCursorPrefix = "v1."

// A bounded cursor identifies the exact visible anchor and the original
// logical query. Its digest checks continuation consistency; it does not
// authorize access. Source and scope permissions and the original receipt
// are independently checked on every page.
func encodeAssetHistoryCursor(ref AssetHistoryReference, policy ingest.Policy, at, known time.Time, generation, config uint64, key []byte) (string, error) {
	anchor := hex.EncodeToString(key)
	checksum, err := evidence.HashValue(struct {
		Schema         string       `json:"schema"`
		TenantID       string       `json:"tenant_id"`
		Region         string       `json:"region"`
		Scope          ingest.Scope `json:"scope"`
		SourceID       string       `json:"source_id"`
		AssetID        string       `json:"asset_id"`
		At             time.Time    `json:"at"`
		KnownAt        time.Time    `json:"known_at"`
		Generation     string       `json:"generation"`
		ConfigRevision string       `json:"config_revision"`
		Anchor         string       `json:"anchor"`
	}{AssetHistorySchema, policy.TenantID, policy.Region, ref.Scope, ref.SourceID, ref.AssetID, at.UTC(), known.UTC(),
		strconv.FormatUint(generation, 10), strconv.FormatUint(config, 10), anchor})
	if err != nil {
		return "", err
	}
	return assetHistoryCursorPrefix + anchor + "." + strings.TrimPrefix(checksum, evidence.HashPrefix), nil
}

func decodeAssetHistoryCursor(raw string) ([]byte, bool) {
	const digestLength = 64
	if len(raw) != len(assetHistoryCursorPrefix)+2*assetVersionKeyLen+1+digestLength || !strings.HasPrefix(raw, assetHistoryCursorPrefix) {
		return nil, false
	}
	anchor, checksum, ok := strings.Cut(strings.TrimPrefix(raw, assetHistoryCursorPrefix), ".")
	if !ok || len(anchor) != 2*assetVersionKeyLen || !evidence.IsHash(evidence.HashPrefix+checksum) {
		return nil, false
	}
	key, err := hex.DecodeString(anchor)
	if err != nil || hex.EncodeToString(key) != anchor || !evidence.IsHash(string(key[32:])) {
		return nil, false
	}
	return key, true
}

// AssetHistory uses the existing asset index and original receipt lineage.
// Neither an absent row nor an absent version implies retirement.
func (s *Store) AssetHistory(ctx context.Context, ref AssetHistoryReference, query AssetHistoryQuery) (AssetHistoryPage, error) {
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
		var ok bool
		before, ok = decodeAssetHistoryCursor(query.Before)
		if !ok {
			return AssetHistoryPage{}, ErrAssetQuery
		}
	}
	history := AssetHistoryPage{Schema: AssetHistorySchema, Scope: ref.Scope, AssetID: ref.AssetID, Versions: []AssetHistoryVersion{}}
	// The ordinary inventory also accepts registered legacy directory
	// sources. Reading their reported history does not assert the separate
	// independent authority required for relation registration.
	validate := func(policy ingest.Policy) bool {
		for _, source := range policy.Sources {
			if source.ID == ref.SourceID && source.Scope == ref.Scope && inventorySource(source) {
				return true
			}
		}
		return false
	}
	metadata, err := s.readAssetView(ctx, ref.Scope, AssetQuery{At: query.At, KnownAt: query.KnownAt, Generation: query.Generation},
		validate, func(index assetIndex, policy ingest.Policy, page *AssetPage) error {
			if before != nil {
				expected, err := encodeAssetHistoryCursor(ref, policy, page.At, page.KnownAt, page.Generation, query.ConfigRevision, before)
				if err != nil {
					return errCorrupt
				}
				if expected != query.Before {
					return ErrAssetQuery
				}
			}
			if !page.IndexReady {
				return nil
			}
			return index.readAssetHistory(ctx, ref, before, query, policy, page, &history)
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

func (i assetIndex) readAssetHistory(ctx context.Context, ref AssetHistoryReference, before []byte, query AssetHistoryQuery,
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
	row := sourceRows.Bucket([]byte(ref.AssetID))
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
		_, err := validateAssetVersion(versions, before, v, ref.AssetID, ref.SourceID, policy, page)
		if err != nil {
			return err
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
			history.NativeID = ""
			page.QueryBudgetExceeded, page.Complete = true, false
			return nil
		}
		budget--
		version, err := validateAssetVersion(versions, k, v, ref.AssetID, ref.SourceID, policy, page)
		if err != nil {
			return err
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
		if len(history.Versions) >= query.Limit || size+version.rowBytes+historyReceiptBytes > assetPageBytes {
			history.NextBefore, err = encodeAssetHistoryCursor(ref, policy, page.At, page.KnownAt, page.Generation, query.ConfigRevision, last)
			return err
		}
		history.Versions = append(history.Versions, AssetHistoryVersion{
			Asset:             version.asset,
			ReceiptSequence:   strconv.FormatUint(version.sequence, 10),
			ReceiptGeneration: strconv.FormatUint(version.generation, 10),
		})
		history.NativeID = version.asset.NativeID
		size += version.rowBytes + historyReceiptBytes
		last = bytes.Clone(k)
		k, v = cursor.Prev()
	}
	return nil
}
