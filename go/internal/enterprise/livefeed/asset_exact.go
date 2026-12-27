package livefeed

import (
	"context"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// ExactAssetPage reads only independently identified assets in one scope from
// the existing asset index. It shares the index advancement and visibility
// checks with AssetPage, but does not enumerate any other asset rows.
func (s *Store) ExactAssetPage(ctx context.Context, scope ingest.Scope, references []assetgraph.RelationEndpoint, query AssetQuery) (AssetPage, error) {
	if len(references) == 0 || len(references) > 2*assetgraph.MaxRelationMappings || query.Limit != 0 || query.AfterID != "" ||
		(!query.KnownAt.IsZero() && (query.At.IsZero() || query.KnownAt.Before(query.At))) {
		return AssetPage{}, ErrAssetQuery
	}
	return s.assetView(ctx, scope, query, references)
}

func validExactAssetReferences(policy ingest.Policy, scope ingest.Scope, references []assetgraph.RelationEndpoint) bool {
	sources := make(map[string]bool)
	for _, source := range policy.Sources {
		if inventorySource(source) && source.Scope == scope && ingest.EvidenceReference(source.AuthorityRef) {
			sources[source.ID] = true
		}
	}
	seen := make(map[assetgraph.RelationEndpoint]bool, len(references))
	for _, ref := range references {
		if !ref.Valid() || ref.Scope != scope || !sources[ref.SourceID] || seen[ref] {
			return false
		}
		seen[ref] = true
	}
	return true
}

func (i assetIndex) readExact(ctx context.Context, policy ingest.Policy, references []assetgraph.RelationEndpoint, page *AssetPage) error {
	if i.bucket == nil {
		return nil
	}
	rows := i.bucket.Bucket(assetRows)
	if rows == nil {
		return errCorrupt
	}
	visible := make(map[string]bool, len(page.Sources))
	for _, source := range page.Sources {
		if source.Active && !source.Gap && source.LastSequence > 0 && source.KnownCoverage && source.IndexedThrough == source.LastSequence {
			visible[source.SourceID] = true
		}
	}
	budget, size := assetHistoryScanLimit, 0
	for _, ref := range references {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !visible[ref.SourceID] {
			continue
		}
		sourceRows := rows.Bucket([]byte(ref.SourceID))
		if sourceRows == nil {
			continue
		}
		id, err := ref.AssetID(policy.TenantID, policy.Region)
		if err != nil {
			return errCorrupt
		}
		row := sourceRows.Bucket([]byte(id))
		if row == nil {
			continue
		}
		versions := row.Bucket(assetVersions)
		if versions == nil || string(row.Get(assetSource)) != ref.SourceID {
			return errCorrupt
		}
		asset, rowBytes, complete, err := versionAt(ctx, versions, id, ref.SourceID, page, &budget)
		if err != nil {
			return err
		}
		if !complete || size+rowBytes > assetPageBytes {
			page.Assets = []assetgraph.Asset{}
			page.QueryBudgetExceeded, page.Complete = true, false
			return nil
		}
		if asset.AssetID == "" {
			continue
		}
		if asset.NativeID != ref.NativeID || asset.TenantID != policy.TenantID || asset.Region != policy.Region {
			return errCorrupt
		}
		page.Assets = append(page.Assets, asset)
		size += rowBytes
	}
	return nil
}
