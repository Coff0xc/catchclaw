package runtimeapi

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const AssetRelationPageSchema = "catchclaw.runtime-asset-relations/v1"

type relationRequest struct {
	TenantID       string       `json:"tenant_id"`
	Region         string       `json:"region"`
	Scope          ingest.Scope `json:"scope"`
	At             time.Time    `json:"at,omitempty"`
	KnownAt        time.Time    `json:"known_at,omitempty"`
	Generation     string       `json:"generation,omitempty"`
	ConfigRevision string       `json:"config_revision,omitempty"`
}

type assetRelationResponse struct {
	Schema         string                      `json:"schema"`
	TenantID       string                      `json:"tenant_id"`
	Region         string                      `json:"region"`
	DataClass      string                      `json:"data_class"`
	Scope          ingest.Scope                `json:"scope"`
	Generation     uint64                      `json:"generation"`
	ConfigRevision uint64                      `json:"config_revision"`
	CapturedAt     time.Time                   `json:"captured_at"`
	At             time.Time                   `json:"at"`
	KnownAt        time.Time                   `json:"known_at"`
	Complete       bool                        `json:"complete"`
	Relations      []assetgraph.RelationResult `json:"relations"`
	ResultDigest   string                      `json:"result_digest"`
}

func (q relationRequest) cutoffs(captured time.Time) (time.Time, time.Time, bool) {
	at, known := q.At.UTC(), q.KnownAt.UTC()
	if at.IsZero() {
		if !known.IsZero() {
			return at, known, false
		}
		at = captured
	}
	if known.IsZero() {
		known = captured
	}
	return at, known, !at.After(known) && !known.After(captured)
}

func relationAuthorized(grant ConsumerGrant, scope ingest.Scope, s assetgraph.RelationSelection) bool {
	m, latest := s.Mapping, s.Latest
	if m.From.Scope != scope && m.To.Scope != scope {
		return false
	}
	// A correction into another scope cannot disclose the relation's older
	// versions to a consumer who lacks permission to that current binding.
	return grant.permits(CapabilityAssets, m.From.Scope) && grant.permits(CapabilityAssets, m.To.Scope) &&
		grant.permits(CapabilityAssets, latest.From.Scope) && grant.permits(CapabilityAssets, latest.To.Scope)
}

type relationEndpointResult struct {
	asset  assetgraph.Asset
	reason string
}

func relationReferences(selections []assetgraph.RelationSelection) map[ingest.Scope]map[assetgraph.RelationEndpoint]bool {
	groups := make(map[ingest.Scope]map[assetgraph.RelationEndpoint]bool)
	for _, selected := range selections {
		if selected.Reason != "" {
			continue
		}
		for _, ref := range []assetgraph.RelationEndpoint{selected.Mapping.From, selected.Mapping.To} {
			if groups[ref.Scope] == nil {
				groups[ref.Scope] = make(map[assetgraph.RelationEndpoint]bool)
			}
			groups[ref.Scope][ref] = true
		}
	}
	return groups
}

func compareScope(a, b ingest.Scope) int {
	if order := strings.Compare(a.Environment, b.Environment); order != 0 {
		return order
	}
	return strings.Compare(a.Connector, b.Connector)
}

func compareEndpoint(a, b assetgraph.RelationEndpoint) int {
	if order := strings.Compare(a.SourceID, b.SourceID); order != 0 {
		return order
	}
	return strings.Compare(a.NativeID, b.NativeID)
}

func (s *Service) readRelationEndpoints(ctx context.Context, groups map[ingest.Scope]map[assetgraph.RelationEndpoint]bool, query livefeed.AssetQuery, maxAge time.Duration) (map[assetgraph.RelationEndpoint]relationEndpointResult, error) {
	result := make(map[assetgraph.RelationEndpoint]relationEndpointResult)
	for _, scope := range slices.SortedFunc(maps.Keys(groups), compareScope) {
		refs := slices.SortedFunc(maps.Keys(groups[scope]), compareEndpoint)
		page, err := s.feed.ExactAssetPage(ctx, scope, refs, query)
		if err != nil {
			return nil, err
		}
		sources := make(map[string]livefeed.AssetSource, len(page.Sources))
		for _, source := range page.Sources {
			sources[source.SourceID] = source
		}
		assets := make(map[assetgraph.RelationEndpoint]assetgraph.Asset, len(page.Assets))
		for _, asset := range page.Assets {
			assets[assetgraph.RelationEndpoint{SourceID: asset.SourceID, Scope: asset.Scope, NativeID: asset.NativeID}] = asset
		}
		for _, ref := range refs {
			source := sources[ref.SourceID]
			age := page.CapturedAt.Sub(source.LastReceivedAt)
			a := assets[ref]
			switch {
			case !source.Active || source.Gap || source.LastSequence == 0:
				result[ref] = relationEndpointResult{reason: "endpoint_unavailable"}
			case source.LastReceivedAt.IsZero() || age < 0 || age > maxAge:
				result[ref] = relationEndpointResult{reason: "endpoint_stale"}
			case !page.IndexReady || page.QueryBudgetExceeded:
				result[ref] = relationEndpointResult{reason: "endpoint_index_pending"}
			case !source.KnownCoverage || a.AssetID == "":
				result[ref] = relationEndpointResult{reason: "endpoint_unavailable"}
			default:
				result[ref] = relationEndpointResult{asset: a}
			}
		}
	}
	return result, nil
}

func resolveRelationRows(selections []assetgraph.RelationSelection, endpoints map[assetgraph.RelationEndpoint]relationEndpointResult) ([]assetgraph.RelationResult, bool) {
	rows := make([]assetgraph.RelationResult, 0, len(selections))
	complete := true
	for _, selection := range selections {
		m := selection.Mapping
		from, to := endpoints[m.From], endpoints[m.To]
		var row assetgraph.RelationResult
		switch {
		case selection.Reason != "":
			row = assetgraph.PendingRelation(m, selection.Reason)
		case from.reason != "":
			row = assetgraph.PendingRelation(m, from.reason)
		case to.reason != "":
			row = assetgraph.PendingRelation(m, to.reason)
		default:
			row = assetgraph.MatchRelation(m, from.asset, to.asset)
		}
		complete = complete && row.State == "linked"
		rows = append(rows, row)
	}
	return rows, complete
}

func (s *Service) assetRelations(w http.ResponseWriter, req *http.Request) {
	c, ok := s.begin(w, req, CapabilityAssets)
	if !ok {
		return
	}
	raw, ok := readBody(w, req, maxReviewBody)
	if !ok {
		return
	}
	var input relationRequest
	if decodeStrict(raw, &input) != nil || !ingest.EvidenceReference(input.Scope.Environment) || !ingest.EvidenceReference(input.Scope.Connector) {
		errorJSON(w, http.StatusBadRequest, "invalid_asset_query")
		return
	}
	policy := c.config.Feed.Policy
	if input.TenantID != policy.TenantID || input.Region != policy.Region || !c.grant.permits(CapabilityAssets, input.Scope) {
		errorJSON(w, http.StatusForbidden, "scope_denied")
		return
	}
	generation, genOK := exactRevision(input.Generation)
	revision, revOK := exactRevision(input.ConfigRevision)
	if !genOK || !revOK || (generation == 0) != (revision == 0) || generation != 0 && (input.At.IsZero() || input.KnownAt.IsZero()) {
		errorJSON(w, http.StatusBadRequest, "invalid_asset_query")
		return
	}
	if revision != 0 && revision != c.config.Revision {
		errorJSON(w, http.StatusConflict, "asset_view_changed")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(w, req, c) {
		return
	}
	head, err := s.feed.SourceStates(req.Context(), []ingest.Scope{input.Scope})
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "asset_inventory_unavailable")
		return
	}
	at, known, valid := input.cutoffs(head.CapturedAt)
	if !valid {
		errorJSON(w, http.StatusBadRequest, "invalid_asset_query")
		return
	}
	if generation != 0 && generation != head.Generation {
		errorJSON(w, http.StatusConflict, "asset_view_changed")
		return
	}
	selections := slices.DeleteFunc(assetgraph.SelectRelations(c.config.AssetRelations, at, known), func(selection assetgraph.RelationSelection) bool {
		return !relationAuthorized(c.grant, input.Scope, selection)
	})
	groups := relationReferences(selections)
	query := livefeed.AssetQuery{At: at, KnownAt: known, Generation: head.Generation}
	endpoints, err := s.readRelationEndpoints(req.Context(), groups, query, time.Duration(c.config.MaxSourceAgeSeconds)*time.Second)
	if err != nil {
		if errors.Is(err, livefeed.ErrAssetViewChanged) {
			errorJSON(w, http.StatusConflict, "asset_view_changed")
		} else {
			errorJSON(w, http.StatusServiceUnavailable, "asset_inventory_unavailable")
		}
		return
	}
	rows, complete := resolveRelationRows(selections, endpoints)
	response := assetRelationResponse{Schema: AssetRelationPageSchema, TenantID: policy.TenantID, Region: policy.Region, DataClass: policy.DataClass,
		Scope: input.Scope, Generation: head.Generation, ConfigRevision: c.config.Revision, CapturedAt: head.CapturedAt, At: at, KnownAt: known,
		Complete: complete, Relations: rows}
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > maxResultBytes {
		errorJSON(w, http.StatusServiceUnavailable, "asset_inventory_unavailable")
		return
	}
	response.ResultDigest = evidence.HashBytes(encoded)
	if !s.current(w, req, c) {
		return
	}
	scopes := slices.Collect(maps.Keys(groups))
	if !slices.Contains(scopes, input.Scope) {
		scopes = append(scopes, input.Scope)
	}
	states, err := s.feed.SourceStates(req.Context(), scopes)
	if err != nil {
		errorJSON(w, http.StatusServiceUnavailable, "asset_inventory_unavailable")
		return
	}
	if states.Generation != head.Generation {
		errorJSON(w, http.StatusConflict, "asset_view_changed")
		return
	}
	writeJSON(w, http.StatusOK, response)
}
