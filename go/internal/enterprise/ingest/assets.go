package ingest

import (
	"bytes"
	"encoding/json"
	"maps"
	"strings"
	"unicode/utf8"
)

const (
	AssetInventorySchema = "catchclaw.ai-asset-inventory-export/v1"
	AssetInventoryKind   = "asset_inventory"
)

// The inventory type is a claim about a particular asset in a registered
// source. Generic technology types alone cannot establish AI applicability.
var assetKindClasses = map[string]string{
	"agent": "ai", "agent_deployment": "ai", "agent_platform": "ai", "model": "ai", "model_endpoint": "ai",
	"mcp_server": "supporting", "agent_tool": "supporting", "agent_plugin": "supporting", "agent_workflow": "supporting",
	"agent_gateway": "supporting", "agent_connector": "supporting", "agent_runtime": "supporting", "agent_policy_engine": "supporting",
	"agent_identity": "supporting", "agent_data_store": "supporting", "agent_registry": "supporting",
	"non_ai_application": "non_ai",
	"tool":               "unknown", "plugin": "unknown", "workflow": "unknown", "gateway": "unknown", "api": "unknown", "data_store": "unknown",
	"vector_store": "unknown", "identity": "unknown", "policy_engine": "unknown", "connector": "unknown", "runtime": "unknown",
	"service": "unknown", "host": "unknown", "queue": "unknown", "registry": "unknown", "unknown": "unknown",
}

// AssetKindClasses returns a detached profile for projection and rule
// fingerprinting. Classification remains scoped to a source-reported type.
func AssetKindClasses() map[string]string { return maps.Clone(assetKindClasses) }

func AssetKindClass(kind string) (string, bool) {
	class, ok := assetKindClasses[kind]
	return class, ok
}

// AssetInventory contains only source-local opaque references, typed claims,
// lifecycle, and optional ownership/version evidence. No endpoints or raw
// configuration are accepted from the directory source.
type AssetInventory struct {
	NativeID       string `json:"native_id"`
	Kind           string `json:"kind"`
	Classification string `json:"classification"`
	OwnerRef       string `json:"owner_ref,omitempty"`
	Version        string `json:"version,omitempty"`
	Lifecycle      string `json:"lifecycle"`
}

func (v AssetInventory) Valid() bool {
	_, knownKind := assetKindClasses[v.Kind]
	return knownKind && EvidenceReference(v.NativeID) && assetClass(v.Classification) &&
		(v.OwnerRef == "" || EvidenceReference(v.OwnerRef)) && (v.Version == "" || EvidenceReference(strings.ReplaceAll(v.Version, "+", "-"))) &&
		(v.Lifecycle == "active" || v.Lifecycle == "retired" || v.Lifecycle == "unknown")
}

func assetClass(v string) bool {
	return v == "ai" || v == "non_ai" || v == "supporting" || v == "unknown"
}

func assetEnvelope(document map[string]any) bool {
	for key, value := range document {
		if value == nil {
			return false
		}
		switch key {
		case "schema", "tenant_id", "region", "source_id", "scope", "data_class", "batch_id", "source_revision", "mode", "cursor",
			"page", "started_at", "ended_at", "records":
		default:
			return false
		}
	}
	return document != nil
}

// DecodeAssetInventoryFacts applies the same strict facts contract when a
// normalized observation is projected from persisted runtime evidence.
func DecodeAssetInventoryFacts(raw []byte) (AssetInventory, error) {
	var value AssetInventory
	var fields map[string]json.RawMessage
	if len(raw) > MaxRuntimeBytes || !utf8.Valid(raw) || json.Unmarshal(raw, &fields) != nil ||
		DecodeDocument(raw, &value) != nil || !value.Valid() {
		return AssetInventory{}, failure("invalid_record", "asset inventory facts are malformed")
	}
	for key, field := range fields {
		switch key {
		case "native_id", "kind", "classification", "owner_ref", "version", "lifecycle":
		default:
			return AssetInventory{}, failure("invalid_record", "asset inventory facts contain unknown fields")
		}
		if bytes.Equal(field, []byte("null")) {
			return AssetInventory{}, failure("invalid_record", "asset inventory facts must use explicit strings or omit optional references")
		}
	}
	return value, nil
}

func assetInventoryRecords(x export) ([]record, error) {
	if !EvidenceReference(x.BatchID) || !EvidenceReference(x.Revision) || (x.Cursor != "" && !EvidenceReference(x.Cursor)) ||
		x.StartedAt == nil || x.EndedAt == nil {
		return nil, failure("invalid_export", "asset inventory requires opaque batch references and a collection window")
	}
	out, err := projection(x, AssetInventoryKind, func(v struct {
		recordMetadata
		AssetInventory
	}) (recordMetadata, bool) {
		// An observed state may have been recorded before this collection.
		return v.recordMetadata, v.Valid() && EvidenceReference(v.EventID) && v.ObservedAt != nil && !v.ObservedAt.After(*x.EndedAt)
	})
	if err != nil {
		return nil, err
	}
	for _, rec := range out {
		if _, err := DecodeAssetInventoryFacts(rec.facts); err != nil {
			return nil, err
		}
	}
	return out, nil
}
