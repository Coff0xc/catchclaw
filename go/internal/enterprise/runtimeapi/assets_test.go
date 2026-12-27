package runtimeapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestAssetsRequiresSeparateCurrentCapabilityAndExactScope(t *testing.T) {
	f := newFixture(t, nil)
	f.pushAll(t)
	h := demoConsumerHeaders(f.Demo, "reviewer-demo")
	request := assetRequest{TenantID: demoTenant, Region: demoRegion, Scope: f.Proposal.Scope, Limit: 50}
	f.send(t, http.MethodPost, AssetsPath, nil, request, http.StatusUnauthorized, nil)
	f.send(t, http.MethodPost, AssetsPath, demoConsumerHeaders(f.Demo, "crm-reader"), request, http.StatusForbidden, nil)
	f.send(t, http.MethodGet, AssetsPath, h, nil, http.StatusMethodNotAllowed, nil)
	elsewhere := request
	elsewhere.TenantID = "unrelated"
	f.send(t, http.MethodPost, AssetsPath, h, elsewhere, http.StatusForbidden, nil)
	elsewhere = request
	elsewhere.Scope.Connector = "outside"
	f.send(t, http.MethodPost, AssetsPath, h, elsewhere, http.StatusForbidden, nil)
	invalid := request
	invalid.KnownAt = time.Now().UTC()
	f.send(t, http.MethodPost, AssetsPath, h, invalid, http.StatusBadRequest, nil)
	invalid.At = invalid.KnownAt.Add(time.Second)
	f.send(t, http.MethodPost, AssetsPath, h, invalid, http.StatusBadRequest, nil)
	var page assetPageResponse
	f.send(t, http.MethodPost, AssetsPath, h, request, http.StatusOK, &page)
	if page.Schema != livefeed.AssetPageSchema || !page.IndexReady || len(page.Assets) != 1 || page.Assets[0].NativeID != f.Proposal.DeploymentID ||
		page.Assets[0].Classification != "ai" || page.Assets[0].Trust != "reported" || !page.CoverageFresh || len(page.ReviewItems) < 1 ||
		page.ReviewVersion != assetreview.RuleVersion || page.ReviewRuleDigest != assetreview.RuleDigest() {
		t.Fatal("legacy directory did not reach the new asset review")
	}
	for _, item := range page.ReviewItems {
		if item.State != "needs_evidence" || item.AssetID != page.Assets[0].AssetID || item.ObservationID != page.Assets[0].ObservationID {
			t.Fatal("an evidence gap was published as a confirmed vulnerability")
		}
	}
	var status statusReport
	f.send(t, http.MethodGet, StatusPath, h, nil, http.StatusOK, &status)
	if !slices.Contains(status.Capabilities, CapabilityAssets) || status.ConfigRevision != f.Config.Revision {
		t.Fatal("consumer asset capability is unavailable to product entry points")
	}
}

func TestFieldAssetIntakePaginationAndRevocationAcrossRestart(t *testing.T) {
	now := time.Now().UTC()
	registration := fieldRegistrationFixture(now)
	registration.Sources[0].Schema = ingest.AssetInventorySchema
	registration.Consumers[0].Capabilities = []string{CapabilityAssets, CapabilityStatus}
	directory := filepath.Join(t.TempDir(), "asset-field")
	workspace, err := ProvisionField(directory, writeRegistrationFixture(t, registration), now)
	if err != nil {
		t.Fatal(err)
	}
	tokens, _ := readProvisionTokens(t, directory, workspace)
	var service *Service
	var server *httptest.Server
	open := func() {
		t.Helper()
		service, err = Open(workspace.State, workspace.Config)
		if err != nil {
			t.Fatal(err)
		}
		server = httptest.NewServer(service)
	}
	closeServer := func() {
		server.Close()
		if err := service.Close(); err != nil {
			t.Fatal(err)
		}
		server, service = nil, nil
	}
	open()
	t.Cleanup(func() {
		if server != nil {
			closeServer()
		}
	})
	source := registration.Sources[0]
	records := []map[string]any{
		{"event_id": "agent-1", "observed_at": now.Add(-time.Second), "native_id": "owned-agent", "kind": "agent", "classification": "ai", "owner_ref": "team-a", "version": "v1", "lifecycle": "active"},
		{"event_id": "app-1", "observed_at": now.Add(-time.Second), "native_id": "ordinary-app", "kind": "non_ai_application", "classification": "non_ai", "lifecycle": "active"},
		{"event_id": "host-1", "observed_at": now.Add(-time.Second), "native_id": "generic-host", "kind": "host", "classification": "ai", "lifecycle": "unknown"},
	}
	payload, err := json.Marshal(map[string]any{"schema": source.Schema, "tenant_id": registration.TenantID, "region": registration.Region,
		"scope": source.Scope, "source_id": source.ID, "source_revision": "inventory-v1", "data_class": "field", "mode": "full", "batch_id": "inventory-batch-1",
		"started_at": now.Add(-time.Minute), "ended_at": now, "page": ingest.Page{Number: 1, Total: 1}, "records": records})
	if err != nil {
		t.Fatal(err)
	}
	producer := map[string]string{"Authorization": "Bearer " + tokens["sources"], livefeed.SourceHeader: source.ID, livefeed.GenerationHeader: "1", livefeed.SequenceHeader: "1"}
	consumer := map[string]string{"Authorization": "Bearer " + tokens["consumers"], ConsumerHeader: registration.Consumers[0].ID, ConsumerGenerationHeader: "1"}
	if err := exchange(t.Context(), server.Client(), server.URL, http.MethodPost, livefeed.PushPath, producer, payload, http.StatusCreated, nil); err != nil {
		t.Fatal(err)
	}
	read := func(query assetRequest, code int, response any) {
		t.Helper()
		body, err := json.Marshal(query)
		if err != nil {
			t.Fatal(err)
		}
		if err := exchange(t.Context(), server.Client(), server.URL, http.MethodPost, AssetsPath, consumer, body, code, response); err != nil {
			t.Fatal(err)
		}
	}
	query := assetRequest{TenantID: registration.TenantID, Region: registration.Region, Scope: source.Scope, Limit: 1}
	var page assetPageResponse
	read(query, http.StatusOK, &page)
	if !page.IndexReady || !page.Complete || !page.CoverageFresh || page.DataClass != "field" || len(page.Assets) != 1 || page.NextAfter == "" || !evidence.IsHash(page.ResultDigest) {
		t.Fatal("first scoped asset page is incomplete")
	}
	digest := page.ResultDigest
	page.ResultDigest = ""
	data, err := json.Marshal(page)
	if err != nil || evidence.HashBytes(data) != digest {
		t.Fatal("asset page digest does not bind the returned page")
	}
	first := page
	classes := map[string]string{page.Assets[0].NativeID: page.Assets[0].Classification}
	for range 2 {
		query.AfterID, query.Generation, query.ConfigRevision = page.NextAfter, strconv.FormatUint(page.Generation, 10), strconv.FormatUint(page.ConfigRevision, 10)
		query.At, query.KnownAt = page.At, page.KnownAt
		page = assetPageResponse{}
		read(query, http.StatusOK, &page)
		if len(page.Assets) != 1 || page.Generation != first.Generation || !page.At.Equal(first.At) || !page.KnownAt.Equal(first.KnownAt) {
			t.Fatal("continuation changed the authorized snapshot")
		}
		classes[page.Assets[0].NativeID] = page.Assets[0].Classification
	}
	if len(classes) != 3 || classes["owned-agent"] != "ai" || classes["ordinary-app"] != "non_ai" || classes["generic-host"] != "unknown" || page.NextAfter != "" {
		t.Fatal("source-provided labels replaced the classification contract or pagination dropped an asset")
	}
	closeServer()
	open()
	restarted := assetRequest{TenantID: query.TenantID, Region: query.Region, Scope: query.Scope, Limit: 50}
	page = assetPageResponse{}
	read(restarted, http.StatusOK, &page)
	if len(page.Assets) != 3 || page.Generation != first.Generation {
		t.Fatal("restart lost or republished a directory receipt")
	}
	config, err := ReadConfig(workspace.Config)
	if err != nil {
		t.Fatal(err)
	}
	config.Revision++
	config.Feed.Grants[0].Generation++
	config.Feed.Grants[0].Revoked = true
	if err := writeJSONFile(workspace.Config, config); err != nil {
		t.Fatal(err)
	}
	read(query, http.StatusConflict, nil)
	page = assetPageResponse{}
	read(restarted, http.StatusOK, &page)
	if page.CoverageFresh || page.Complete || len(page.Assets) != 0 || len(page.Sources) != 1 || page.Sources[0].Active {
		t.Fatal("revoked producer evidence was still published as a current asset view")
	}
}
