package ingest

import (
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	RuntimePurpose    = "runtime_evidence"
	MaxRuntimeBytes   = 1 << 20
	MaxRuntimeRecords = 1024
)

// AuthorizeRuntime uses the locally registered producer, never the source or
// destination asserted in an export. It grants no offline import or write.
func (p Policy) AuthorizeRuntime(sourceID, destinationRegion string) (Route, error) {
	if p.Schema != PolicySchema || !EvidenceReference(p.TenantID) || !EvidenceReference(p.Region) {
		return Route{}, failure("invalid_policy", "runtime tenant and region are required")
	}
	if p.Purpose != RuntimePurpose || p.DataClass != "synthetic" && p.DataClass != "field" {
		return Route{}, failure("use_denied", "runtime evidence registration required")
	}
	route, err := p.registeredRoute(sourceID, destinationRegion)
	if err != nil {
		return Route{}, err
	}
	s := route.source
	if !EvidenceReference(s.ID) || !EvidenceReference(s.Scope.Environment) || !EvidenceReference(s.Scope.Connector) ||
		s.AuthorityRef != "" && !EvidenceReference(s.AuthorityRef) {
		return Route{}, failure("invalid_policy", "runtime source and scope require explicit identifiers")
	}
	switch s.Schema {
	case AssetInventorySchema:
		if !EvidenceReference(s.AuthorityRef) {
			return Route{}, failure("invalid_policy", "asset inventory requires an explicit source authority")
		}
		return route, nil
	case DirectorySchema, TasksSchema, PermissionsSchema, ToolCallsSchema, ApprovalsSchema, BusinessSchema,
		BehaviorTasksSchema, BehaviorGrantsSchema, BehaviorInvocationsSchema, BehaviorLedgerSchema:
		return route, nil
	default:
		return Route{}, failure("source_denied", "format is outside runtime evidence")
	}
}

// NormalizeRuntime accepts one complete export per producer sequence number.
// A late event may predate collection. Neither collection nor business time
// determines when the receiver first knew the fact.
func NormalizeRuntime(route Route, data []byte, receivedAt time.Time) (Batch, error) {
	if route.purpose != RuntimePurpose || receivedAt.IsZero() {
		return Batch{}, failure("invalid_context", "runtime route and receiver time required")
	}
	if len(data) > MaxRuntimeBytes {
		return Batch{}, failure("input_too_large", "runtime export exceeds the byte limit")
	}
	// encoding/json accepts case-insensitive field aliases. Require the
	// registered lower-case keys before the normal adapter sees the record.
	var document map[string]any
	if !utf8.Valid(data) || json.Unmarshal(data, &document) != nil || !runtimeShape(document, 0) {
		return Batch{}, failure("invalid_export", "expected one bounded runtime export")
	}
	if route.source.Schema == AssetInventorySchema && !assetEnvelope(document) {
		return Batch{}, failure("invalid_export", "asset inventory requires an allowlisted envelope without null fields")
	}
	if records, ok := document["records"].([]any); ok && len(records) > MaxRuntimeRecords {
		return Batch{}, failure("too_many_records", "runtime export exceeds the record limit")
	}
	// Revision is repeated in every normalized observation and its identity.
	if revision, ok := document["source_revision"].(string); ok && len(revision) > 256 {
		return Batch{}, failure("invalid_export", "source revision exceeds the runtime limit")
	}
	batch, err := normalize(route, data, receivedAt)
	if err != nil {
		return Batch{}, err
	}
	run := batch.Run
	if run.Page == nil || run.Page.Number != 1 || run.Page.Total != 1 {
		return Batch{}, failure("incomplete_export", "a single complete page is required")
	}
	if run.StartedAt == nil || run.EndedAt == nil || run.EndedAt.After(receivedAt) {
		return Batch{}, failure("invalid_time", "collection must end by receipt")
	}
	for _, obs := range batch.Observations {
		if obs.ExternalEventID == "" {
			return Batch{}, failure("invalid_record", "an external event identity is required")
		}
		if obs.ObservedAt == nil || obs.ObservedAt.After(*run.EndedAt) {
			return Batch{}, failure("invalid_time", "observation must be dated by collection end")
		}
	}
	return batch, nil
}

func runtimeShape(value any, depth int) bool {
	if depth > 6 {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, field := range v {
			if strings.IndexFunc(key, func(r rune) bool { return r >= utf8.RuneSelf || r >= 'A' && r <= 'Z' }) >= 0 || !runtimeShape(field, depth+1) {
				return false
			}
		}
	case []any:
		for _, item := range v {
			if !runtimeShape(item, depth+1) {
				return false
			}
		}
	}
	return true
}
