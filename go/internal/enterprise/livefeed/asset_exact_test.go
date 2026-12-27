package livefeed

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func TestExactAssetLookupAgainstOriginalReplay(t *testing.T) {
	now := fixed
	c := fixture(now)
	c.Policy.Sources[0].Schema = ingest.AssetInventorySchema
	c.Policy.Sources[0].AuthorityRef = "fixture-owner"
	source := c.Policy.Sources[0]
	s := openTest(t, filepath.Join(t.TempDir(), "exact.db"), c, func() time.Time { return now })
	var records []item
	for i := range 300 {
		id := fmt.Sprintf("asset-%03d", i)
		records = append(records, assetItem(id, id, "release", fixed.Add(-time.Minute)))
	}
	wire := inventoryWire(t, c, source.ID, 1, "r1", now, records...)
	invoke(t, s, request(source.ID, 1, wire), 201, "accepted")
	page, err := s.AssetPage(t.Context(), source.Scope, AssetQuery{Limit: 1, At: now, KnownAt: now})
	if err != nil || len(page.Assets) != 1 || page.NextAfter == "" || !page.IndexReady {
		t.Fatal("fixture did not require an ordinary paginated query")
	}
	oracle := replayAssets(t, s, source.Scope, now, now)
	if len(oracle) != len(records) {
		t.Fatal("original receipt replay lost assets")
	}
	// Choose rows beyond the first ordinary asset page instead of scanning
	// through each intermediate page or replaying original packets.
	selected := []assetgraph.Asset{oracle[199], oracle[299]}
	refs := []assetgraph.RelationEndpoint{{SourceID: source.ID, Scope: source.Scope, NativeID: selected[0].NativeID},
		{SourceID: source.ID, Scope: source.Scope, NativeID: selected[1].NativeID}, {SourceID: source.ID, Scope: source.Scope, NativeID: "absent"}}
	exact, err := s.ExactAssetPage(t.Context(), source.Scope, refs, AssetQuery{Generation: page.Generation, At: now, KnownAt: now})
	if err != nil || !exact.IndexReady || len(exact.Assets) != 2 || exact.NextAfter != "" || exact.QueryBudgetExceeded {
		t.Fatal("exact asset point-read returned unrelated rows or lost an exact match")
	}
	for i, asset := range exact.Assets {
		if asset.AssetID != selected[i].AssetID || asset.ObservationID != selected[i].ObservationID || !asset.ReceivedAt.Equal(selected[i].ReceivedAt) {
			t.Fatal("point-read diverged from the full receipt replay oracle")
		}
	}
	invalid := append([]assetgraph.RelationEndpoint(nil), refs...)
	invalid[0].Scope.Connector = "unregistered"
	if _, err := s.ExactAssetPage(t.Context(), source.Scope, invalid, AssetQuery{}); !errors.Is(err, ErrAssetQuery) {
		t.Fatal("unregistered exact source or scope accepted")
	}
	c.Grants[0].Generation++
	c.Grants[0].Revoked = true
	if err := s.Reload(c); err != nil {
		t.Fatal(err)
	}
	if inactive, err := s.ExactAssetPage(t.Context(), source.Scope, refs, AssetQuery{At: now, KnownAt: now}); err != nil || len(inactive.Assets) != 0 {
		t.Fatal("revoked source remained visible via exact point-read")
	}
}
