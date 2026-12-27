// Package assetgraph projects source-local inventory observations. A shared
// name, type or alias never establishes identity across registered sources.
package assetgraph

import (
	"errors"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	ClassificationRuleVersion = "catchclaw.asset-classification/v1"
	classUnknown              = "unknown"
	classConflict             = "conflicting"
	reasonUnknown             = "insufficient_kind_evidence"
	reasonConflict            = "classification_conflict"
	legacyKind                = "agent_deployment"
	legacyClass               = "ai"
	legacyReason              = "legacy_agent_deployment"
)

var classReasons = map[string]string{
	"ai":         "kind_ai_component",
	"supporting": "kind_ai_support",
	"non_ai":     "kind_non_ai_application",
}

// ClassificationRuleDigest fingerprints the deployed kind mapping, unknown
// behavior, conflict handling, reason codes and legacy projection.
func ClassificationRuleDigest() string {
	digest, _ := evidence.HashValue(struct {
		Version                               string
		KindClasses, ClassReasons             map[string]string
		UnknownClass, UnknownReason           string
		ConflictClass, ConflictReason         string
		LegacyKind, LegacyClass, LegacyReason string
		UnknownDeclaration                    string
	}{ClassificationRuleVersion, ingest.AssetKindClasses(), classReasons, classUnknown, reasonUnknown,
		classConflict, reasonConflict, legacyKind, legacyClass, legacyReason, "kind_class_only"})
	return digest
}

// Asset is one reported observation of one source-local asset. Its class is
// derived from the declared kind and may disagree with the source's own class.
// Missing owner and version remain empty; old directories have unknown lifecycle.
type Asset struct {
	AssetID                string       `json:"asset_id"`
	TenantID               string       `json:"tenant_id"`
	Region                 string       `json:"region"`
	SourceID               string       `json:"source_id"`
	NativeID               string       `json:"native_id"`
	Kind                   string       `json:"kind"`
	Classification         string       `json:"classification"`
	ReportedClassification string       `json:"reported_classification"`
	Reason                 string       `json:"reason"`
	OwnerRef               string       `json:"owner_ref"`
	OwnerStatus            string       `json:"owner_status"`
	Version                string       `json:"version"`
	Lifecycle              string       `json:"lifecycle"`
	ObservationID          string       `json:"observation_id"`
	SourceRunID            string       `json:"source_run_id"`
	Revision               string       `json:"revision"`
	Trust                  string       `json:"trust"`
	Scope                  ingest.Scope `json:"scope"`
	ObservedAt             time.Time    `json:"observed_at,omitzero"`
	ReceivedAt             time.Time    `json:"received_at"`
}

var ErrInvalidBatch = errors.New("invalid_asset_batch")
var ErrInvalidObservation = errors.New("invalid_asset_observation")

// ProjectBatch expects normalized evidence from the caller's authorized
// intake. It checks the local lineage and contract but cannot grant or infer
// authority: the actual producer registration is controlled by the intake.
// A complete export still covers only what its registered source reported.
func ProjectBatch(batch ingest.Batch) ([]Asset, error) {
	run := batch.Run
	if run.Format != ingest.AssetInventorySchema && run.Format != ingest.DirectorySchema {
		return nil, nil
	}
	if !validRun(run) {
		return nil, ErrInvalidBatch
	}
	seen := make(map[string]bool, len(batch.Observations))
	assets := make([]Asset, 0, len(batch.Observations))
	for _, obs := range batch.Observations {
		if seen[obs.ID] || !validObservation(run, obs) {
			return nil, ErrInvalidObservation
		}
		seen[obs.ID] = true
		asset := Asset{TenantID: run.TenantID, Region: run.Region, SourceID: run.SourceID, Scope: run.Scope,
			ObservationID: obs.ID, SourceRunID: run.RunID, Revision: obs.Revision, Trust: obs.Lineage.Trust, ReceivedAt: obs.IngestedAt.UTC()}
		if obs.ObservedAt != nil {
			asset.ObservedAt = obs.ObservedAt.UTC()
		}
		var ok bool
		if run.Format == ingest.AssetInventorySchema {
			ok = projectInventory(&asset, obs)
		} else {
			ok = projectLegacy(&asset, obs)
		}
		if !ok {
			return nil, ErrInvalidObservation
		}
		var err error
		asset.AssetID, err = AssetIdentity(asset.TenantID, asset.Region, asset.Scope, asset.SourceID, asset.NativeID)
		if err != nil {
			return nil, ErrInvalidObservation
		}
		assets = append(assets, asset)
	}
	return assets, nil
}

// AssetIdentity binds the same exact source-local identity used by the asset
// projection and the durable asset index. It makes no equivalence claim across
// sources and does not authorize a caller to retrieve an asset.
func AssetIdentity(tenant, region string, scope ingest.Scope, source, nativeID string) (string, error) {
	return evidence.HashValue(struct {
		TenantID string       `json:"tenant_id"`
		Region   string       `json:"region"`
		Scope    ingest.Scope `json:"scope"`
		SourceID string       `json:"source_id"`
		NativeID string       `json:"native_id"`
	}{tenant, region, scope, source, nativeID})
}

func validRun(run ingest.SourceRun) bool {
	if run.Schema != ingest.SourceRunSchema || !evidence.IsHash(run.RunID) || !evidence.IsHash(run.InputDigest) ||
		!present(run.TenantID) || !present(run.Region) || !present(run.SourceID) || !present(run.Scope.Environment) || !present(run.Scope.Connector) {
		return false
	}
	if run.Format == ingest.DirectorySchema {
		// Preserve the original local directory contract, including historical
		// snapshots and content-addressed records with no observation time.
		return true
	}
	return run.Purpose == ingest.RuntimePurpose && (run.DataClass == "synthetic" || run.DataClass == "field") &&
		ingest.EvidenceReference(run.TenantID) && ingest.EvidenceReference(run.Region) && ingest.EvidenceReference(run.SourceID) &&
		ingest.EvidenceReference(run.Scope.Environment) && ingest.EvidenceReference(run.Scope.Connector) && ingest.EvidenceReference(run.BatchID) &&
		run.Page != nil && run.Page.Number == 1 && run.Page.Total == 1 && run.Completeness == "complete" &&
		run.StartedAt != nil && !run.StartedAt.IsZero() && run.EndedAt != nil && !run.EndedAt.Before(*run.StartedAt)
}

func validObservation(run ingest.SourceRun, obs ingest.Observation) bool {
	if obs.Schema != ingest.ObservationSchema || !evidence.IsHash(obs.ID) || obs.SourceRunID != run.RunID || obs.Scope != run.Scope ||
		obs.Lineage.Format != run.Format || obs.Lineage.Trust != "reported" || !present(obs.Revision) || obs.IngestedAt.IsZero() ||
		obs.Redaction != "allowlisted_fields" || (obs.ObservedAt != nil && obs.ObservedAt.IsZero()) {
		return false
	}
	if run.Format == ingest.DirectorySchema {
		return (obs.Lineage.Identity == "external" && present(obs.ExternalEventID)) || (obs.Lineage.Identity == "content" && obs.ExternalEventID == "")
	}
	return obs.Lineage.Identity == "external" && ingest.EvidenceReference(obs.ExternalEventID) && ingest.EvidenceReference(obs.Revision) &&
		obs.ObservedAt != nil && !obs.ObservedAt.After(*run.EndedAt) && !run.EndedAt.After(obs.IngestedAt)
}

func projectInventory(asset *Asset, obs ingest.Observation) bool {
	facts, err := ingest.DecodeAssetInventoryFacts(obs.Facts)
	if obs.Kind != ingest.AssetInventoryKind || err != nil {
		return false
	}
	asset.NativeID, asset.Kind, asset.ReportedClassification = facts.NativeID, facts.Kind, facts.Classification
	asset.Classification, asset.Reason = classify(facts.Kind, facts.Classification)
	asset.OwnerRef, asset.Version, asset.Lifecycle = facts.OwnerRef, facts.Version, facts.Lifecycle
	asset.OwnerStatus = classUnknown
	if asset.OwnerRef != "" {
		asset.OwnerStatus = "reported"
	}
	return true
}

func classify(kind, reported string) (string, string) {
	class, _ := ingest.AssetKindClass(kind)
	if class == classUnknown {
		return classUnknown, reasonUnknown
	}
	if reported != classUnknown && reported != class {
		return classConflict, reasonConflict
	}
	return class, classReasons[class]
}

func projectLegacy(asset *Asset, obs ingest.Observation) bool {
	var facts ingest.DirectoryDeployment
	if obs.Kind != ingest.DirectoryDeploymentKind || ingest.DecodeDocument(obs.Facts, &facts) != nil || !facts.Valid(obs.ObservedAt) {
		return false
	}
	asset.NativeID, asset.Kind, asset.Classification = facts.DeploymentID, legacyKind, legacyClass
	asset.Reason, asset.ReportedClassification = legacyReason, classUnknown
	asset.OwnerRef, asset.Version, asset.OwnerStatus = facts.OwnerRef, facts.Release, facts.OwnerStatus
	if asset.OwnerStatus == "" || asset.OwnerRef == "" {
		asset.OwnerStatus = classUnknown
	}
	asset.Lifecycle = classUnknown
	return true
}

func present(value string) bool { return value != "" && strings.TrimSpace(value) == value }
