package assetgraph

import (
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	RelationMappingSchema = "catchclaw.asset-relation-mapping/v1"
	MaxRelationMappings   = 256
	UsesModel             = "uses_model"
	UsesMCP               = "uses_mcp"
	HostedOn              = "hosted_on"
)

var ErrInvalidRelations = errors.New("invalid_asset_relation_registration")

// RelationEndpoint is an independently identified asset, never a display name
// or alias match. The runtime policy must separately authorize this source.
type RelationEndpoint struct {
	SourceID string       `json:"source_id"`
	Scope    ingest.Scope `json:"scope"`
	NativeID string       `json:"native_id"`
}

func (e RelationEndpoint) Valid() bool {
	return ingest.EvidenceReference(e.SourceID) && ingest.EvidenceReference(e.Scope.Environment) &&
		ingest.EvidenceReference(e.Scope.Connector) && ingest.EvidenceReference(e.NativeID)
}

func (e RelationEndpoint) AssetID(tenant, region string) (string, error) {
	if !e.Valid() {
		return "", ErrInvalidRelations
	}
	return AssetIdentity(tenant, region, e.Scope, e.SourceID, e.NativeID)
}

// RelationMapping is an operator-registered claim with independent proof.
// Revisions append under a stable relation ID. The valid interval is half-open;
// KnownAt is the operator-recorded knowledge time of this mapping revision.
type RelationMapping struct {
	Schema     string           `json:"schema"`
	RelationID string           `json:"relation_id"`
	Revision   uint64           `json:"revision"`
	Kind       string           `json:"kind"`
	From       RelationEndpoint `json:"from"`
	To         RelationEndpoint `json:"to"`
	ProofRef   string           `json:"proof_ref"`
	ValidFrom  time.Time        `json:"valid_from"`
	ValidUntil time.Time        `json:"valid_until"`
	KnownAt    time.Time        `json:"known_at"`
	Revoked    bool             `json:"revoked,omitempty"`
}

type relationTuple struct {
	From, To RelationEndpoint
	Kind     string
}

func ValidateRelations(policy ingest.Policy, rows []RelationMapping) error {
	if len(rows) > MaxRelationMappings {
		return ErrInvalidRelations
	}
	if len(rows) == 0 {
		return nil
	}
	sources := make(map[string]ingest.Source, len(policy.Sources))
	for _, source := range policy.Sources {
		sources[source.ID] = source
	}
	history := make(map[string][]RelationMapping)
	tuples := make(map[relationTuple]string)
	for _, row := range rows {
		if row.Schema != RelationMappingSchema || !ingest.EvidenceReference(row.RelationID) || !ingest.EvidenceReference(row.ProofRef) ||
			row.Revision == 0 || !validRelationKind(row.Kind) || row.ValidFrom.IsZero() || row.KnownAt.IsZero() ||
			!row.ValidUntil.After(row.ValidFrom) || row.From.SourceID == row.To.SourceID ||
			!registeredEndpoint(policy, sources, row.From) || !registeredEndpoint(policy, sources, row.To) {
			return ErrInvalidRelations
		}
		tuple := relationTuple{row.From, row.To, row.Kind}
		if previous, exists := tuples[tuple]; exists && previous != row.RelationID {
			return ErrInvalidRelations
		}
		tuples[tuple] = row.RelationID
		history[row.RelationID] = append(history[row.RelationID], row)
	}
	for _, versions := range history {
		sortRelationHistory(versions)
		for i, version := range versions {
			if version.Revision != uint64(i+1) || i > 0 && !version.KnownAt.After(versions[i-1].KnownAt) {
				return ErrInvalidRelations
			}
		}
	}
	return nil
}

func registeredEndpoint(p ingest.Policy, sources map[string]ingest.Source, endpoint RelationEndpoint) bool {
	if !endpoint.Valid() {
		return false
	}
	source, ok := sources[endpoint.SourceID]
	if !ok || source.Scope != endpoint.Scope || !ingest.EvidenceReference(source.AuthorityRef) ||
		(source.Schema != ingest.AssetInventorySchema && source.Schema != ingest.DirectorySchema) {
		return false
	}
	_, err := p.AuthorizeRuntime(endpoint.SourceID, p.Region)
	return err == nil
}

func validRelationKind(kind string) bool {
	return kind == UsesModel || kind == UsesMCP || kind == HostedOn
}

func sortRelationHistory(rows []RelationMapping) {
	slices.SortFunc(rows, func(a, b RelationMapping) int {
		if a.Revision < b.Revision {
			return -1
		}
		if a.Revision > b.Revision {
			return 1
		}
		return 0
	})
}

// RelationSelection is internal to the authorizing query. Neither a future
// mapping nor an endpoint outside the consumer's grant is a publishable row.
type RelationSelection struct {
	Mapping RelationMapping
	Latest  RelationMapping
	Reason  string
}

// SelectRelations resolves the two operator mapping clocks. A future-effective
// correction leaves the earlier effective revision in force until its start.
// Once effective, a withdrawal or expiry cannot fall back to an older link.
func SelectRelations(rows []RelationMapping, at, knownAt time.Time) []RelationSelection {
	history := make(map[string][]RelationMapping)
	for _, row := range rows {
		history[row.RelationID] = append(history[row.RelationID], row)
	}
	result := make([]RelationSelection, 0, len(history))
	for _, id := range slices.Sorted(maps.Keys(history)) {
		versions := history[id]
		sortRelationHistory(versions)
		var known, effective *RelationMapping
		for i := range versions {
			row := &versions[i]
			if row.KnownAt.After(knownAt) {
				continue
			}
			known = row
			if !row.ValidFrom.After(at) {
				effective = row
			}
		}
		if known == nil {
			continue
		}
		selected := RelationSelection{Latest: versions[len(versions)-1]}
		switch {
		case effective == nil:
			selected.Mapping, selected.Reason = *known, "mapping_not_effective"
		case effective.Revoked:
			selected.Mapping, selected.Reason = *effective, "mapping_revoked"
		case !at.Before(effective.ValidUntil):
			selected.Mapping, selected.Reason = *effective, "mapping_expired"
		default:
			selected.Mapping = *effective
		}
		result = append(result, selected)
	}
	return result
}

// RelationWitness cites only the exact, visible normalized observation. No
// original material or unapproved endpoint is represented by this result.
type RelationWitness struct {
	AssetID       string       `json:"asset_id"`
	NativeID      string       `json:"native_id"`
	SourceID      string       `json:"source_id"`
	Scope         ingest.Scope `json:"scope"`
	Kind          string       `json:"kind"`
	ObservationID string       `json:"observation_id"`
	SourceRunID   string       `json:"source_run_id"`
	ObservedAt    time.Time    `json:"observed_at"`
	ReceivedAt    time.Time    `json:"received_at"`
}

type RelationResult struct {
	RelationID string           `json:"relation_id"`
	Revision   uint64           `json:"revision"`
	Kind       string           `json:"kind"`
	State      string           `json:"state"`
	Reason     string           `json:"reason"`
	ProofRef   string           `json:"proof_ref,omitempty"`
	From       *RelationWitness `json:"from,omitempty"`
	To         *RelationWitness `json:"to,omitempty"`
}

func PendingRelation(mapping RelationMapping, reason string) RelationResult {
	return RelationResult{RelationID: mapping.RelationID, Revision: mapping.Revision, Kind: mapping.Kind, State: "pending", Reason: reason}
}

// MatchRelation evaluates two exact, currently authorized observations supplied
// by the caller. A linked result means the operator mapping and observations
// agree; it does not independently prove actual invocation or ownership.
func MatchRelation(mapping RelationMapping, from, to Asset) RelationResult {
	if !sameEndpoint(mapping.From, from) || !sameEndpoint(mapping.To, to) || from.TenantID != to.TenantID || from.Region != to.Region {
		return PendingRelation(mapping, "endpoint_unavailable")
	}
	if from.Classification == classConflict || to.Classification == classConflict {
		return PendingRelation(mapping, "endpoint_classification_conflict")
	}
	if from.Lifecycle != "active" || to.Lifecycle != "active" {
		return PendingRelation(mapping, "endpoint_lifecycle_unresolved")
	}
	if !compatibleRelation(mapping.Kind, from.Kind, to.Kind) {
		return PendingRelation(mapping, "endpoint_kind_mismatch")
	}
	return RelationResult{RelationID: mapping.RelationID, Revision: mapping.Revision, Kind: mapping.Kind, State: "linked", Reason: "operator_mapping_matched",
		ProofRef: mapping.ProofRef, From: witness(from), To: witness(to)}
}

func sameEndpoint(endpoint RelationEndpoint, asset Asset) bool {
	if asset.AssetID == "" || asset.SourceID != endpoint.SourceID || asset.Scope != endpoint.Scope || asset.NativeID != endpoint.NativeID || asset.Trust != "reported" ||
		!evidence.IsHash(asset.ObservationID) || !evidence.IsHash(asset.SourceRunID) || asset.ObservedAt.IsZero() || asset.ReceivedAt.IsZero() || asset.ObservedAt.After(asset.ReceivedAt) {
		return false
	}
	id, err := endpoint.AssetID(asset.TenantID, asset.Region)
	return err == nil && id == asset.AssetID
}

func compatibleRelation(kind, from, to string) bool {
	agent := from == "agent" || from == "agent_deployment" || from == "agent_platform" || from == "agent_workflow"
	if !agent {
		return false
	}
	switch kind {
	case UsesModel:
		return to == "model" || to == "model_endpoint"
	case UsesMCP:
		return to == "mcp_server"
	case HostedOn:
		return to == "agent_runtime" || to == "runtime" || to == "host" || to == "service"
	}
	return false
}

func witness(asset Asset) *RelationWitness {
	return &RelationWitness{AssetID: asset.AssetID, NativeID: asset.NativeID, SourceID: asset.SourceID, Scope: asset.Scope, Kind: asset.Kind,
		ObservationID: asset.ObservationID, SourceRunID: asset.SourceRunID, ObservedAt: asset.ObservedAt, ReceivedAt: asset.ReceivedAt}
}
