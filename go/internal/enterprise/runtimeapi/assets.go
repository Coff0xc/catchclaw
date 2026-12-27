package runtimeapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// assetRequest uses exact decimal strings for publication revisions so that
// browser clients can page without losing uint64 precision.
type assetRequest struct {
	TenantID       string       `json:"tenant_id"`
	Region         string       `json:"region"`
	Scope          ingest.Scope `json:"scope"`
	Limit          int          `json:"limit,omitempty"`
	AfterID        string       `json:"after_id,omitempty"`
	Generation     string       `json:"generation,omitempty"`
	ConfigRevision string       `json:"config_revision,omitempty"`
	At             time.Time    `json:"at,omitempty"`
	KnownAt        time.Time    `json:"known_at,omitempty"`
}

type assetPageResponse struct {
	livefeed.AssetPage
	TenantID            string             `json:"tenant_id"`
	Region              string             `json:"region"`
	DataClass           string             `json:"data_class"`
	ConfigRevision      uint64             `json:"config_revision"`
	MaxSourceAgeSeconds int                `json:"max_source_age_seconds"`
	CoverageFresh       bool               `json:"coverage_fresh"`
	ReviewVersion       string             `json:"review_version"`
	ReviewRuleDigest    string             `json:"review_rule_digest"`
	ReviewItems         []assetreview.Item `json:"review_items"`
	ResultDigest        string             `json:"result_digest"`
}

func exactRevision(value string) (uint64, bool) {
	if value == "" {
		return 0, true
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	return parsed, err == nil && parsed != 0 && strconv.FormatUint(parsed, 10) == value
}

func (r assetRequest) query(configRevision uint64) (livefeed.AssetQuery, bool) {
	generation, generationOK := exactRevision(r.Generation)
	config, configOK := exactRevision(r.ConfigRevision)
	if !generationOK || !configOK || r.Limit < 0 || r.Limit > livefeed.MaxAssetPageLimit ||
		(r.AfterID != "" && (!evidence.IsHash(r.AfterID) || generation == 0 || config == 0 || r.At.IsZero() || r.KnownAt.IsZero())) ||
		(!r.KnownAt.IsZero() && (r.At.IsZero() || r.KnownAt.Before(r.At))) ||
		(r.AfterID == "" && (generation != 0 || config != 0)) || (config != 0 && config != configRevision) {
		return livefeed.AssetQuery{}, false
	}
	return livefeed.AssetQuery{Limit: r.Limit, AfterID: r.AfterID, Generation: generation, At: r.At, KnownAt: r.KnownAt}, true
}

func assetCoverageFresh(page livefeed.AssetPage, maxAge time.Duration) bool {
	if !page.Complete || !page.IndexReady || page.QueryBudgetExceeded || len(page.Sources) == 0 {
		return false
	}
	for _, source := range page.Sources {
		age := page.CapturedAt.Sub(source.LastReceivedAt)
		if !source.Active || source.Gap || !source.KnownCoverage || source.LastReceivedAt.IsZero() || age < 0 || age > maxAge {
			return false
		}
	}
	return true
}

func (s *Service) assets(w http.ResponseWriter, req *http.Request) {
	c, ok := s.begin(w, req, CapabilityAssets)
	if !ok {
		return
	}
	raw, ok := readBody(w, req, maxReviewBody)
	if !ok {
		return
	}
	var input assetRequest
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
	query, valid := input.query(c.config.Revision)
	if !valid {
		errorJSON(w, http.StatusBadRequest, "invalid_asset_query")
		return
	}
	// Order the page and its publication against accepted producer batches and
	// every operator config replacement. No raw export is returned to clients.
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(w, req, c) {
		return
	}
	page, err := s.feed.AssetPage(req.Context(), input.Scope, query)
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
	if page.Assets == nil {
		page.Assets = []assetgraph.Asset{}
	}
	if page.Sources == nil {
		page.Sources = []livefeed.AssetSource{}
	}
	response := assetPageResponse{
		AssetPage: page, TenantID: policy.TenantID, Region: policy.Region, DataClass: policy.DataClass,
		ConfigRevision: c.config.Revision, MaxSourceAgeSeconds: c.config.MaxSourceAgeSeconds,
		CoverageFresh: assetCoverageFresh(page, time.Duration(c.config.MaxSourceAgeSeconds)*time.Second),
		ReviewVersion: assetreview.RuleVersion, ReviewRuleDigest: assetreview.RuleDigest(), ReviewItems: assetreview.Evaluate(page.Assets),
	}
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
