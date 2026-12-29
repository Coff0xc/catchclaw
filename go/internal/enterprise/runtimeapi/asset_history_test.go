package runtimeapi

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestAssetHistoryScopedAPIAndPinnedContinuation(t *testing.T) {
	f := newFixture(t, nil)
	f.pushAll(t)
	h := demoConsumerHeaders(f.Demo, "reviewer-demo")
	pageQuery := assetRequest{TenantID: demoTenant, Region: demoRegion, Scope: f.Proposal.Scope, Limit: 50}
	var inventory assetPageResponse
	f.send(t, http.MethodPost, AssetsPath, h, pageQuery, http.StatusOK, &inventory)
	if len(inventory.Assets) != 1 {
		t.Fatal("expected one original directory asset")
	}
	asset := inventory.Assets[0]
	var directory map[string]any
	for _, export := range f.Exports {
		if export.SourceID == asset.SourceID {
			if err := json.Unmarshal(export.Data, &directory); err != nil {
				t.Fatal(err)
			}
		}
	}
	if directory == nil {
		t.Fatal("missing authorized original directory export")
	}
	records := directory["records"].([]any)
	var first map[string]any
	for _, value := range records {
		r := value.(map[string]any)
		if r["deployment_id"] == asset.NativeID {
			first = r
			break
		}
	}
	if first == nil {
		t.Fatal("missing original native identity")
	}
	first["event_id"], first["release"] = "history-correction", "history-v2"
	legacy := map[string]any{}
	for key, value := range first {
		legacy[key] = value
	}
	legacy["event_id"], legacy["deployment_id"] = "legacy-history", "legacy/ 中文 deployment"
	directory["batch_id"], directory["source_revision"] = "directory-history-2", "history-v2"
	directory["records"] = []any{first, legacy}
	heads := demoProducerHeaders(f.Demo, asset.SourceID)
	heads[livefeed.SequenceHeader] = "2"
	f.send(t, http.MethodPost, livefeed.PushPath, heads, directory, http.StatusCreated, nil)

	request := assetHistoryRequest{TenantID: demoTenant, Region: demoRegion, Scope: f.Proposal.Scope,
		SourceID: asset.SourceID, AssetID: asset.AssetID, Limit: 1}
	f.send(t, http.MethodPost, AssetHistoryPath, nil, request, http.StatusUnauthorized, nil)
	f.send(t, http.MethodPost, AssetHistoryPath, demoConsumerHeaders(f.Demo, "crm-reader"), request, http.StatusForbidden, nil)
	f.send(t, http.MethodGet, AssetHistoryPath, h, nil, http.StatusMethodNotAllowed, nil)
	outside := request
	outside.Region = "outside"
	f.send(t, http.MethodPost, AssetHistoryPath, h, outside, http.StatusForbidden, nil)
	outside = request
	outside.Scope.Connector = "outside"
	f.send(t, http.MethodPost, AssetHistoryPath, h, outside, http.StatusForbidden, nil)
	outside = request
	outside.SourceID = "unregistered"
	f.send(t, http.MethodPost, AssetHistoryPath, h, outside, http.StatusBadRequest, nil)
	var page assetHistoryResponse
	f.send(t, http.MethodPost, AssetHistoryPath, h, request, http.StatusOK, &page)
	if page.Schema != livefeed.AssetHistorySchema || !page.IndexReady || page.Source.SourceID != asset.SourceID ||
		len(page.Versions) != 1 || page.Versions[0].ReceiptSequence != "2" || page.NextBefore == "" ||
		page.NativeID != asset.NativeID || page.AssetID != asset.AssetID {
		t.Fatal("exact history API did not return the latest original observation")
	}
	digest := page.ResultDigest
	page.ResultDigest = ""
	raw, err := json.Marshal(page)
	if err != nil || evidence.HashBytes(raw) != digest {
		t.Fatal("history response digest does not bind the returned page")
	}
	next := request
	next.Before, next.At, next.KnownAt = page.NextBefore, page.At, page.KnownAt
	next.Generation, next.ConfigRevision = strconv.FormatUint(page.Generation, 10), strconv.FormatUint(page.ConfigRevision, 10)
	var previous assetHistoryResponse
	f.send(t, http.MethodPost, AssetHistoryPath, h, next, http.StatusOK, &previous)
	if len(previous.Versions) != 1 || previous.NextBefore != "" || previous.Versions[0].ReceiptSequence != "1" ||
		!reflect.DeepEqual(previous.Versions[0].Asset, asset) {
		t.Fatal("history continuation selected a different asset or report")
	}
	// Read the legacy identity by the exact returned asset hash instead of
	// attempting to send its display identifier through a narrower wire profile.
	f.send(t, http.MethodPost, AssetsPath, h, pageQuery, http.StatusOK, &inventory)
	i := slices.IndexFunc(inventory.Assets, func(a assetgraph.Asset) bool { return a.NativeID == legacy["deployment_id"] })
	if i < 0 {
		t.Fatal("legacy Unicode/space/slash identity missing")
	}
	legacyRequest := request
	legacyRequest.AssetID = inventory.Assets[i].AssetID
	var legacyPage assetHistoryResponse
	f.send(t, http.MethodPost, AssetHistoryPath, h, legacyRequest, http.StatusOK, &legacyPage)
	if len(legacyPage.Versions) != 1 || !reflect.DeepEqual(legacyPage.Versions[0].Asset, inventory.Assets[i]) {
		t.Fatal("legacy exact asset history unavailable")
	}
	config := cloneConfig(t, f.Config)
	config.Revision++
	f.save(t, config)
	f.send(t, http.MethodPost, AssetHistoryPath, h, next, http.StatusConflict, nil)
	f.send(t, http.MethodPost, AssetsPath, h, pageQuery, http.StatusOK, &inventory)
	next.ConfigRevision, next.Generation = strconv.FormatUint(inventory.ConfigRevision, 10), strconv.FormatUint(inventory.Generation, 10)
	f.send(t, http.MethodPost, AssetHistoryPath, h, next, http.StatusBadRequest, nil)
}
