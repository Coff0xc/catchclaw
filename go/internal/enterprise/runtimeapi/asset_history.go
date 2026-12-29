package runtimeapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type assetHistoryRequest struct {
	TenantID       string       `json:"tenant_id"`
	Region         string       `json:"region"`
	Scope          ingest.Scope `json:"scope"`
	SourceID       string       `json:"source_id"`
	NativeID       string       `json:"native_id"`
	Limit          int          `json:"limit,omitempty"`
	Before         string       `json:"before,omitempty"`
	Generation     string       `json:"generation,omitempty"`
	ConfigRevision string       `json:"config_revision,omitempty"`
	At             time.Time    `json:"at,omitempty"`
	KnownAt        time.Time    `json:"known_at,omitempty"`
}

type assetHistoryResponse struct {
	livefeed.AssetHistoryPage
	TenantID            string `json:"tenant_id"`
	Region              string `json:"region"`
	DataClass           string `json:"data_class"`
	ConfigRevision      uint64 `json:"config_revision"`
	MaxSourceAgeSeconds int    `json:"max_source_age_seconds"`
	CoverageFresh       bool   `json:"coverage_fresh"`
	ResultDigest        string `json:"result_digest"`
}

func (r assetHistoryRequest) query(configRevision uint64) (assetgraph.RelationEndpoint, livefeed.AssetHistoryQuery, bool) {
	ref := assetgraph.RelationEndpoint{SourceID: r.SourceID, Scope: r.Scope, NativeID: r.NativeID}
	generation, genOK := exactRevision(r.Generation)
	config, configOK := exactRevision(r.ConfigRevision)
	if !ref.Valid() || !genOK || !configOK || (generation == 0) != (config == 0) ||
		(config != 0 && config != configRevision) || r.Limit < 0 || r.Limit > livefeed.MaxAssetPageLimit ||
		(!r.KnownAt.IsZero() && (r.At.IsZero() || r.KnownAt.Before(r.At))) ||
		(generation != 0 && (r.At.IsZero() || r.KnownAt.IsZero())) || (r.Before != "" && generation == 0) {
		return ref, livefeed.AssetHistoryQuery{}, false
	}
	return ref, livefeed.AssetHistoryQuery{Limit: r.Limit, Before: r.Before, Generation: generation, At: r.At, KnownAt: r.KnownAt}, true
}

func (s *Service) assetHistory(w http.ResponseWriter, req *http.Request) {
	c, ok := s.begin(w, req, CapabilityAssets)
	if !ok {
		return
	}
	raw, ok := readBody(w, req, maxReviewBody)
	if !ok {
		return
	}
	var input assetHistoryRequest
	if decodeStrict(raw, &input) != nil || !ingest.EvidenceReference(input.Scope.Environment) || !ingest.EvidenceReference(input.Scope.Connector) {
		errorJSON(w, http.StatusBadRequest, "invalid_asset_query")
		return
	}
	policy := c.config.Feed.Policy
	if input.TenantID != policy.TenantID || input.Region != policy.Region || !c.grant.permits(CapabilityAssets, input.Scope) {
		errorJSON(w, http.StatusForbidden, "scope_denied")
		return
	}
	if config, ok := exactRevision(input.ConfigRevision); ok && config != 0 && config != c.config.Revision {
		errorJSON(w, http.StatusConflict, "asset_view_changed")
		return
	}
	ref, query, ok := input.query(c.config.Revision)
	if !ok {
		errorJSON(w, http.StatusBadRequest, "invalid_asset_query")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(w, req, c) {
		return
	}
	page, err := s.feed.AssetHistory(req.Context(), ref, query)
	if err != nil {
		switch {
		case errors.Is(err, livefeed.ErrAssetViewChanged):
			errorJSON(w, http.StatusConflict, "asset_view_changed")
		case errors.Is(err, livefeed.ErrAssetQuery):
			errorJSON(w, http.StatusBadRequest, "invalid_asset_query")
		default:
			errorJSON(w, http.StatusServiceUnavailable, "asset_inventory_unavailable")
		}
		return
	}
	// The exact source is subject to the same freshness/continuous coverage
	// requirement as an ordinary asset page.
	age := page.CapturedAt.Sub(page.Source.LastReceivedAt)
	fresh := page.Complete && page.IndexReady && !page.QueryBudgetExceeded && page.Source.Active && !page.Source.Gap &&
		page.Source.KnownCoverage && !page.Source.LastReceivedAt.IsZero() && age >= 0 &&
		age <= time.Duration(c.config.MaxSourceAgeSeconds)*time.Second
	response := assetHistoryResponse{AssetHistoryPage: page, TenantID: policy.TenantID, Region: policy.Region,
		DataClass: policy.DataClass, ConfigRevision: c.config.Revision, MaxSourceAgeSeconds: c.config.MaxSourceAgeSeconds, CoverageFresh: fresh}
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > maxResultBytes {
		errorJSON(w, http.StatusServiceUnavailable, "asset_inventory_unavailable")
		return
	}
	response.ResultDigest = evidence.HashBytes(encoded)
	if !s.current(w, req, c) {
		return
	}
	states, err := s.feed.SourceStates(req.Context(), []ingest.Scope{input.Scope})
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "asset_inventory_unavailable")
		return
	}
	if states.Generation != page.Generation {
		errorJSON(w, http.StatusConflict, "asset_view_changed")
		return
	}
	writeJSON(w, http.StatusOK, response)
}
