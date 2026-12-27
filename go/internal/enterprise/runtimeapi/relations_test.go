package runtimeapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type relationAPIFixture struct {
	config          Config
	path, directory string
	tokens          map[string]string
	service         *Service
	server          *httptest.Server
}

func newRelationAPIFixture(t *testing.T) *relationAPIFixture {
	t.Helper()
	now := time.Now().UTC()
	sources := []ingest.Source{
		{ID: "agent-directory", Schema: ingest.AssetInventorySchema, Scope: ingest.Scope{Environment: "development", Connector: "agent-catalog"}, AuthorityRef: "agent-catalog-authority"},
		{ID: "model-directory", Schema: ingest.AssetInventorySchema, Scope: ingest.Scope{Environment: "development", Connector: "model-catalog"}, AuthorityRef: "model-catalog-authority"},
		{ID: "hidden-directory", Schema: ingest.AssetInventorySchema, Scope: ingest.Scope{Environment: "private", Connector: "other-catalog"}, AuthorityRef: "other-authority"},
	}
	f := &relationAPIFixture{directory: t.TempDir(), tokens: make(map[string]string)}
	f.path = filepath.Join(t.TempDir(), "config.json")
	f.config = Config{Schema: ConfigSchema, Revision: 1, Feed: livefeed.Config{Policy: ingest.Policy{Schema: ingest.PolicySchema,
		TenantID: "relation-tenant", Region: "local-region", Purpose: ingest.RuntimePurpose, DataClass: "synthetic", OutputDir: ".", Sources: sources}},
		MaxSourceAgeSeconds: 3600, MaxAuditEntries: 100}
	for _, source := range sources {
		token, hash, err := demoToken()
		if err != nil {
			t.Fatal(err)
		}
		f.tokens[source.ID] = token
		f.config.Feed.Grants = append(f.config.Feed.Grants, livefeed.Grant{SourceID: source.ID, Generation: 1, TokenSHA256: hash,
			NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(2 * time.Hour)})
	}
	for _, item := range []struct {
		id           string
		scopes       []ingest.Scope
		capabilities []string
	}{
		{"full-reviewer", []ingest.Scope{sources[0].Scope, sources[1].Scope}, []string{CapabilityStatus, CapabilityAssets}},
		{"limited-reviewer", []ingest.Scope{sources[0].Scope}, []string{CapabilityStatus, CapabilityAssets}},
		{"status-reviewer", []ingest.Scope{sources[0].Scope, sources[1].Scope}, []string{CapabilityStatus}},
	} {
		token, hash, err := demoToken()
		if err != nil {
			t.Fatal(err)
		}
		f.tokens[item.id] = token
		f.config.Consumers = append(f.config.Consumers, ConsumerGrant{ID: item.id, Generation: 1, TokenSHA256: hash,
			Scopes: item.scopes, Capabilities: item.capabilities, NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(2 * time.Hour)})
	}
	for _, target := range []struct {
		id, native, proof string
		source            ingest.Source
	}{
		{"relation-model", "same-native-model", "model-proof", sources[1]},
		{"relation-missing", "missing-model", "missing-proof", sources[1]},
		{"hidden-relation-id", "same-native-model", "hidden-proof", sources[2]},
	} {
		f.config.AssetRelations = append(f.config.AssetRelations, assetgraph.RelationMapping{Schema: assetgraph.RelationMappingSchema,
			RelationID: target.id, Revision: 1, Kind: assetgraph.UsesModel,
			From:     assetgraph.RelationEndpoint{SourceID: sources[0].ID, Scope: sources[0].Scope, NativeID: "owned-agent"},
			To:       assetgraph.RelationEndpoint{SourceID: target.source.ID, Scope: target.source.Scope, NativeID: target.native},
			ProofRef: target.proof, ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour), KnownAt: now.Add(-time.Minute)})
	}
	f.save(t, f.config)
	f.open(t)
	t.Cleanup(func() {
		if f.server != nil {
			f.close(t)
		}
	})
	return f
}

func (f *relationAPIFixture) save(t *testing.T, cfg Config) {
	t.Helper()
	if err := writeJSONFile(f.path, cfg); err != nil {
		t.Fatal(err)
	}
}

func (f *relationAPIFixture) open(t *testing.T) {
	t.Helper()
	service, err := Open(f.directory, f.path)
	if err != nil {
		t.Fatal(err)
	}
	f.service, f.server = service, httptest.NewServer(service)
}

func (f *relationAPIFixture) close(t *testing.T) {
	t.Helper()
	f.server.Close()
	if err := f.service.Close(); err != nil {
		t.Fatal(err)
	}
	f.server, f.service = nil, nil
}

func (f *relationAPIFixture) consumer(id string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + f.tokens[id], ConsumerHeader: id, ConsumerGenerationHeader: "1"}
}

func (f *relationAPIFixture) query(t *testing.T, q relationRequest, consumer string, status int) (assetRelationResponse, string) {
	t.Helper()
	data, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	var raw json.RawMessage
	var target any
	if status == http.StatusOK {
		target = &raw
	}
	if err := exchange(t.Context(), f.server.Client(), f.server.URL, http.MethodPost, AssetRelationsPath, f.consumer(consumer), data, status, target); err != nil {
		t.Fatal(err)
	}
	var result assetRelationResponse
	if status == http.StatusOK {
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		saved := result.ResultDigest
		result.ResultDigest = ""
		encoded, err := json.Marshal(result)
		if err != nil || saved != evidence.HashBytes(encoded) {
			t.Fatal("relation result digest does not bind published evidence")
		}
		result.ResultDigest = saved
	}
	return result, string(raw)
}

func (f *relationAPIFixture) push(t *testing.T, sourceIndex, seq int, native, kind, lifecycle string) livefeed.Receipt {
	t.Helper()
	now := time.Now().UTC()
	source := f.config.Feed.Policy.Sources[sourceIndex]
	classification := "ai"
	if kind == "service" {
		classification = "unknown"
	}
	payload, err := json.Marshal(map[string]any{
		"schema": source.Schema, "tenant_id": f.config.Feed.Policy.TenantID, "region": f.config.Feed.Policy.Region, "source_id": source.ID,
		"scope": source.Scope, "data_class": "synthetic", "batch_id": fmt.Sprintf("asset-batch-%d", seq), "source_revision": fmt.Sprintf("source-r%d", seq),
		"mode": "full", "page": ingest.Page{Number: 1, Total: 1}, "started_at": now.Add(-time.Minute), "ended_at": now,
		"records": []map[string]any{{"event_id": fmt.Sprintf("event-%d", seq), "observed_at": now.Add(-time.Second), "native_id": native, "kind": kind,
			"classification": classification, "lifecycle": lifecycle}},
	})
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Authorization": "Bearer " + f.tokens[source.ID], livefeed.SourceHeader: source.ID, livefeed.GenerationHeader: "1", livefeed.SequenceHeader: strconv.Itoa(seq)}
	var receipt livefeed.Receipt
	if err := exchange(t.Context(), f.server.Client(), f.server.URL, http.MethodPost, livefeed.PushPath, headers, payload, http.StatusCreated, &receipt); err != nil {
		t.Fatal(err)
	}
	return receipt
}

func relationState(t *testing.T, page assetRelationResponse, id, state, reason string) assetgraph.RelationResult {
	t.Helper()
	for _, row := range page.Relations {
		if row.RelationID == id {
			if row.State != state || row.Reason != reason {
				t.Fatalf("unexpected relation state %s/%s for %s", row.State, row.Reason, id)
			}
			if state == "pending" && (row.From != nil || row.To != nil || row.ProofRef != "") {
				t.Fatal("pending relation leaked partial endpoints or proof")
			}
			return row
		}
	}
	t.Fatalf("relation %s missing", id)
	return assetgraph.RelationResult{}
}

func TestAssetRelationsAuthorizedExactIndexAndHistory(t *testing.T) {
	f := newRelationAPIFixture(t)
	q := relationRequest{TenantID: f.config.Feed.Policy.TenantID, Region: f.config.Feed.Policy.Region, Scope: f.config.Feed.Policy.Sources[0].Scope}
	page, raw := f.query(t, q, "full-reviewer", http.StatusOK)
	if len(page.Relations) != 2 || page.Complete || strings.Contains(raw, "hidden-") || strings.Contains(raw, "same-native-model") {
		t.Fatal("missing data or hidden scope disclosed an endpoint")
	}
	relationState(t, page, "relation-model", "pending", "endpoint_unavailable")
	f.query(t, q, "status-reviewer", http.StatusForbidden)
	if limited, raw := f.query(t, q, "limited-reviewer", http.StatusOK); len(limited.Relations) != 0 || strings.Contains(raw, "relation-model") {
		t.Fatal("one-scope consumer learned cross-scope relationship existence")
	}
	f.push(t, 0, 1, "owned-agent", "agent", "active")
	f.push(t, 2, 1, "same-native-model", "model", "active")
	page, _ = f.query(t, q, "full-reviewer", http.StatusOK)
	relationState(t, page, "relation-model", "pending", "endpoint_unavailable")
	f.push(t, 1, 1, "same-native-model", "model", "active")
	linked, raw := f.query(t, q, "full-reviewer", http.StatusOK)
	row := relationState(t, linked, "relation-model", "linked", "operator_mapping_matched")
	relationState(t, linked, "relation-missing", "pending", "endpoint_unavailable")
	if row.From == nil || row.To == nil || row.From.NativeID != "owned-agent" || row.To.SourceID != "model-directory" || row.ProofRef != "model-proof" ||
		strings.Contains(raw, "hidden-directory") || strings.Contains(raw, "hidden-proof") || linked.Complete {
		t.Fatal("incorrect exact source binding, missing proof, hidden source or false completeness")
	}
	var inventory assetPageResponse
	assetQuery, _ := json.Marshal(assetRequest{TenantID: q.TenantID, Region: q.Region, Scope: q.Scope, Limit: 50, At: linked.At, KnownAt: linked.KnownAt})
	if err := exchange(t.Context(), f.server.Client(), f.server.URL, http.MethodPost, AssetsPath, f.consumer("full-reviewer"), assetQuery, http.StatusOK, &inventory); err != nil ||
		len(inventory.Assets) != 1 || inventory.Assets[0].AssetID != row.From.AssetID || inventory.Assets[0].ObservationID != row.From.ObservationID {
		t.Fatal("exact relationship query diverged from existing asset projection")
	}
	f.close(t)
	f.open(t)
	page, _ = f.query(t, q, "full-reviewer", http.StatusOK)
	if stable := relationState(t, page, "relation-model", "linked", "operator_mapping_matched"); stable.From.AssetID != row.From.AssetID || stable.To.ObservationID != row.To.ObservationID {
		t.Fatal("relation index changed across restart")
	}
	f.push(t, 1, 2, "same-native-model", "model", "retired")
	page, _ = f.query(t, q, "full-reviewer", http.StatusOK)
	relationState(t, page, "relation-model", "pending", "endpoint_lifecycle_unresolved")
	pinned := q
	pinned.At, pinned.KnownAt, pinned.Generation, pinned.ConfigRevision = linked.At, linked.KnownAt, strconv.FormatUint(linked.Generation, 10), strconv.FormatUint(linked.ConfigRevision, 10)
	f.query(t, pinned, "full-reviewer", http.StatusConflict)
	historical := q
	historical.At, historical.KnownAt = linked.At, linked.KnownAt
	page, _ = f.query(t, historical, "full-reviewer", http.StatusOK)
	relationState(t, page, "relation-model", "linked", "operator_mapping_matched")
	f.push(t, 1, 3, "same-native-model", "model", "active")
	page, _ = f.query(t, q, "full-reviewer", http.StatusOK)
	relationState(t, page, "relation-model", "linked", "operator_mapping_matched")
	corrected := f.config.AssetRelations[0]
	corrected.Revision, corrected.To.NativeID, corrected.ProofRef = 2, "corrected-model-missing", "correction-proof"
	corrected.KnownAt, corrected.ValidFrom = time.Now().UTC(), time.Now().UTC()
	f.config.Revision++
	f.config.AssetRelations = append(f.config.AssetRelations, corrected)
	f.save(t, f.config)
	page, _ = f.query(t, q, "full-reviewer", http.StatusOK)
	if changed := relationState(t, page, "relation-model", "pending", "endpoint_unavailable"); changed.Revision != 2 {
		t.Fatal("correction did not replace the current mapping")
	}
	page, _ = f.query(t, historical, "full-reviewer", http.StatusOK)
	if original := relationState(t, page, "relation-model", "linked", "operator_mapping_matched"); original.Revision != 1 || original.ProofRef != "model-proof" {
		t.Fatal("historical mapping evidence overwritten")
	}
	withdrawn := corrected
	withdrawn.Revision, withdrawn.Revoked = 3, true
	withdrawn.KnownAt, withdrawn.ValidFrom = time.Now().UTC(), time.Now().UTC()
	f.config.Revision++
	f.config.AssetRelations = append(f.config.AssetRelations, withdrawn)
	f.save(t, f.config)
	page, _ = f.query(t, q, "full-reviewer", http.StatusOK)
	relationState(t, page, "relation-model", "pending", "mapping_revoked")
	f.close(t)
	f.open(t)
	page, _ = f.query(t, q, "full-reviewer", http.StatusOK)
	relationState(t, page, "relation-model", "pending", "mapping_revoked")
	bad := cloneConfig(t, f.config)
	bad.Revision++
	bad.AssetRelations[0].ProofRef = "rewritten-old-proof"
	f.save(t, bad)
	f.query(t, q, "full-reviewer", http.StatusServiceUnavailable)
	f.config.Revision++
	f.config.Feed.Grants[1].Generation++
	f.config.Feed.Grants[1].Revoked = true
	f.save(t, f.config)
	page, raw = f.query(t, historical, "full-reviewer", http.StatusOK)
	relationState(t, page, "relation-model", "pending", "endpoint_unavailable")
	if strings.Contains(raw, "same-native-model") || strings.Contains(raw, "model-proof") {
		t.Fatal("withdrawn source disclosed historical identity or proof")
	}
}

func TestFieldRegistrationCarriesAssetRelations(t *testing.T) {
	f := newRelationAPIFixture(t)
	now := time.Now().UTC()
	r := FieldRegistration{Schema: FieldRegistrationSchema, AuthorizationRef: "field-approved", TenantID: f.config.Feed.Policy.TenantID,
		Region: f.config.Feed.Policy.Region, MaxSourceAgeSeconds: 300, MaxAuditEntries: 100, AssetRelations: f.config.AssetRelations}
	for _, source := range f.config.Feed.Policy.Sources {
		r.Sources = append(r.Sources, RegisteredProducer{Source: source, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)})
	}
	r.Consumers = []RegisteredConsumer{{ID: "field-reader", Scopes: []ingest.Scope{r.Sources[0].Scope, r.Sources[1].Scope}, Capabilities: []string{CapabilityStatus, CapabilityAssets}, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}}
	workspace, err := ProvisionField(filepath.Join(t.TempDir(), "field-relations"), writeRegistrationFixture(t, r), now)
	if err != nil {
		t.Fatal(err)
	}
	config, err := ReadConfig(workspace.Config)
	if err != nil || len(config.AssetRelations) != len(r.AssetRelations) || config.Feed.Policy.DataClass != "field" {
		t.Fatal("field provisioner omitted explicit relation mapping")
	}
}

func TestLegacyConfigAndControlWithoutRelations(t *testing.T) {
	demo, err := NewDemo(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	previous, err := nextControl(controlRecord{}, demo.Config)
	if err != nil {
		t.Fatal(err)
	}
	configRaw, err := json.Marshal(demo.Config)
	if err != nil || strings.Contains(string(configRaw), `"asset_relations"`) || previous.Digest != evidence.HashBytes(configRaw) {
		t.Fatal("empty relation registration changed legacy config identity")
	}
	raw, err := json.Marshal(previous)
	if err != nil || strings.Contains(string(raw), `"asset_relations"`) {
		t.Fatal("empty relation registration changed the legacy control record")
	}
	var restored controlRecord
	if err := decodeStrict(raw, &restored); err != nil {
		t.Fatal(err)
	}
	if next, err := nextControl(restored, demo.Config); err != nil || next.Digest != previous.Digest || next.Revision != previous.Revision {
		t.Fatal("legacy persisted config could not reopen unchanged")
	}
}
