package runtimeconnector

import (
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	AssetCatalogRegistrationSchema        = "catchclaw.asset-catalog-registration/v1"
	KubernetesDeploymentList              = "kubernetes_deployment_list"
	DockerContainerInspect                = "docker_container_inspect"
	OllamaModelList                       = "ollama_model_list"
	VSCodeMCPConfig                       = "vscode_mcp_config"
	CopilotMCPConfig                      = "copilot_mcp_config"
	errCatalogShape                reason = "invalid_asset_catalog"
	errCatalogDigest               reason = "asset_catalog_digest_mismatch"
	errCatalogIncomplete           reason = "asset_catalog_incomplete"
	errCatalogScope                reason = "asset_catalog_scope_mismatch"
	errCatalogBinding              reason = "asset_catalog_binding_mismatch"
	errCatalogTime                 reason = "asset_catalog_time_invalid"
)

// AssetCatalogRegistration comes from an independent authorized operator.
// The target is an opaque cluster, engine or model-server reference, not a network
// destination. The digest pins the exact input bytes to this manifest.
type AssetCatalogRegistration struct {
	Schema              string           `json:"schema"`
	TenantID            string           `json:"tenant_id"`
	Region              string           `json:"region"`
	DataClass           string           `json:"data_class"`
	Source              ingest.Source    `json:"source"`
	Format              string           `json:"format"`
	TargetRef           string           `json:"target_ref"`
	Namespace           string           `json:"namespace,omitempty"`
	ListResourceVersion string           `json:"list_resource_version,omitempty"`
	ExportDigest        string           `json:"export_digest"`
	Revision            string           `json:"source_revision"`
	NotBefore           time.Time        `json:"not_before"`
	ExpiresAt           time.Time        `json:"expires_at"`
	Revoked             bool             `json:"revoked"`
	WindowStart         time.Time        `json:"window_start"`
	WindowEnd           time.Time        `json:"window_end"`
	Bindings            []CatalogBinding `json:"bindings"`
}

// CatalogBinding is one independently authorized asset identity. Type,
// ownership and release claims use independent operator evidence. Model
// catalogs match native content digests; Docker bindings can pin an image ID.
type CatalogBinding struct {
	UID            string `json:"uid"`
	Name           string `json:"name"`
	ProofRef       string `json:"proof_ref"`
	Kind           string `json:"kind,omitempty"`
	Classification string `json:"classification,omitempty"`
	OwnerRef       string `json:"owner_ref,omitempty"`
	Version        string `json:"version,omitempty"`
	ExpectedDigest string `json:"expected_digest,omitempty"`
	Transport      string `json:"transport,omitempty"`
}

type AssetCatalog struct {
	route        ingest.Route
	registration AssetCatalogRegistration
	bindings     map[string]CatalogBinding
}

type AssetCatalogResult struct {
	Data        []byte
	Assets      int
	UnknownKind int
}

// OpenAssetCatalog authorizes the operator's manifest before the caller reads
// the native export. The policy is the independently maintained runtime policy.
func OpenAssetCatalog(policyJSON, registrationJSON []byte, now time.Time) (*AssetCatalog, error) {
	var p ingest.Policy
	var r AssetCatalogRegistration
	if _, ok := localDocument(policyJSON, &p); !ok {
		return nil, errPolicy
	}
	fields, ok := localDocument(registrationJSON, &r)
	_, explicitRevocation := fields["revoked"].(bool)
	_, explicitBindings := fields["bindings"].([]any)
	if !ok || !explicitRevocation || !explicitBindings || !catalogManifestFields(fields, r.Format) || r.Schema != AssetCatalogRegistrationSchema ||
		!refs(r.TargetRef, r.Revision, r.Source.AuthorityRef) || !evidence.IsHash(r.ExportDigest) ||
		r.NotBefore.IsZero() || !r.ExpiresAt.After(r.NotBefore) || r.WindowStart.IsZero() ||
		r.WindowStart.Before(r.NotBefore) || r.WindowEnd.Before(r.WindowStart) || !r.WindowEnd.Before(r.ExpiresAt) {
		return nil, errConfig
	}
	if !r.active(now) {
		return nil, errInactive
	}
	if !r.validTarget() || len(r.Bindings) > ingest.MaxRuntimeRecords {
		return nil, errBinding
	}
	if p.OutputDir == "" {
		p.OutputDir = "."
	}
	data, err := json.Marshal(p)
	if err != nil {
		return nil, errPolicy
	}
	p, err = ingest.ParsePolicy(data)
	if err != nil {
		return nil, errPolicy
	}
	route, err := p.AuthorizeRuntime(r.Source.ID, r.Region)
	if err != nil || p.TenantID != r.TenantID || p.DataClass != r.DataClass || r.Source.Schema != ingest.AssetInventorySchema {
		return nil, errDenied
	}
	for _, s := range p.Sources {
		if s.ID == r.Source.ID && s != r.Source {
			return nil, errDenied
		}
	}
	bindings := make(map[string]CatalogBinding, len(r.Bindings))
	names := make(map[string]bool, len(r.Bindings))
	for _, b := range r.Bindings {
		if r.Format == OllamaModelList {
			b, err = prepareOllamaBinding(b)
			if err != nil {
				return nil, err
			}
		} else if mcpCatalogFormat(r.Format) {
			b, err = prepareMCPBinding(b)
			if err != nil {
				return nil, err
			}
		} else if b.Kind == "" {
			b.Kind = "unknown"
		}
		if b.Classification == "" {
			b.Classification = "unknown"
		}
		if !r.validIdentity(b.UID, b.Name) || !ingest.EvidenceReference(b.ProofRef) || names[b.Name] ||
			!(ingest.AssetInventory{NativeID: b.UID, Kind: b.Kind, Classification: b.Classification,
				OwnerRef: b.OwnerRef, Version: b.Version, Lifecycle: "unknown"}).Valid() {
			return nil, errBinding
		}
		if _, exists := bindings[b.UID]; exists {
			return nil, errBinding
		}
		bindings[b.UID], names[b.Name] = b, true
	}
	return &AssetCatalog{route: route, registration: r, bindings: bindings}, nil
}

func catalogManifestFields(fields object, format string) bool {
	for _, value := range fields {
		if value == nil {
			return false
		}
	}
	for _, value := range fields["bindings"].([]any) {
		binding, ok := value.(object)
		if !ok {
			return false
		}
		for key, field := range binding {
			if field == nil || (key == "transport" && !mcpCatalogFormat(format)) {
				return false
			}
			if key == "expected_digest" && format != OllamaModelList && (format != DockerContainerInspect || !dockerImageDigest(asString(field))) {
				return false
			}
		}
	}
	return true
}

func (r AssetCatalogRegistration) active(now time.Time) bool {
	return !now.IsZero() && !r.Revoked && !now.Before(r.WindowEnd) && now.Before(r.ExpiresAt)
}

func (r AssetCatalogRegistration) validTarget() bool {
	switch r.Format {
	case KubernetesDeploymentList:
		return dnsLabel(r.Namespace) && resourceVersion(r.ListResourceVersion)
	case DockerContainerInspect, OllamaModelList, VSCodeMCPConfig, CopilotMCPConfig:
		return r.Namespace == "" && r.ListResourceVersion == ""
	default:
		return false
	}
}

func (r AssetCatalogRegistration) validIdentity(uid, name string) bool {
	switch r.Format {
	case KubernetesDeploymentList:
		return ingest.EvidenceReference(uid) && dnsName(name)
	case DockerContainerInspect:
		return dockerID(uid) && dockerName(name)
	case OllamaModelList:
		return ingest.EvidenceReference(uid) && ollamaModelName(name)
	case VSCodeMCPConfig, CopilotMCPConfig:
		return ingest.EvidenceReference(uid) && mcpServerName(name)
	}
	return false
}

type catalogRow struct {
	UID, Name, Lifecycle string
}

type assetObservation struct {
	ingest.AssetInventory
	EventID    string    `json:"event_id"`
	ObservedAt time.Time `json:"observed_at"`
}

type assetExport struct {
	Schema    string             `json:"schema"`
	TenantID  string             `json:"tenant_id"`
	Region    string             `json:"region"`
	SourceID  string             `json:"source_id"`
	Scope     ingest.Scope       `json:"scope"`
	DataClass string             `json:"data_class"`
	Revision  string             `json:"source_revision"`
	BatchID   string             `json:"batch_id"`
	Mode      string             `json:"mode"`
	Page      ingest.Page        `json:"page"`
	StartedAt time.Time          `json:"started_at"`
	EndedAt   time.Time          `json:"ended_at"`
	Records   []assetObservation `json:"records"`
}

// Convert projects one complete native inventory into a runtime report. The
// original digest and all native names, labels, environment, network and image
// configuration stay local. UID and target are bound into an opaque ID.
func (c *AssetCatalog) Convert(raw []byte, now time.Time) (AssetCatalogResult, error) {
	if c == nil || !c.registration.active(now) {
		return AssetCatalogResult{}, errInactive
	}
	if len(raw) > MaxDocumentBytes {
		return AssetCatalogResult{}, errLimit
	}
	if evidence.HashBytes(raw) != c.registration.ExportDigest {
		return AssetCatalogResult{}, errCatalogDigest
	}
	parseRaw := raw
	if c.registration.Format == VSCodeMCPConfig {
		var ok bool
		parseRaw, ok = editorJSONC(raw)
		if !ok {
			return AssetCatalogResult{}, errCatalogShape
		}
	}
	doc, ok := nativeCatalogDocument(parseRaw)
	if !ok {
		return AssetCatalogResult{}, errCatalogShape
	}
	var rows []catalogRow
	var err error
	switch c.registration.Format {
	case KubernetesDeploymentList:
		rows, err = kubernetesRows(doc, c.registration)
	case DockerContainerInspect:
		rows, err = dockerRows(doc, c.registration, c.bindings)
	case OllamaModelList:
		rows, err = ollamaRows(doc, c.registration, c.bindings)
	case VSCodeMCPConfig, CopilotMCPConfig:
		rows, err = mcpConfigRows(doc, c.registration, c.bindings)
	default:
		return AssetCatalogResult{}, errCatalogShape
	}
	if err != nil {
		return AssetCatalogResult{}, err
	}
	if len(rows) != len(c.bindings) {
		return AssetCatalogResult{}, errCatalogIncomplete
	}
	seen := make(map[string]catalogRow, len(rows))
	for _, row := range rows {
		b, found := c.bindings[row.UID]
		if !found || b.Name != row.Name {
			return AssetCatalogResult{}, errCatalogBinding
		}
		if _, duplicate := seen[row.UID]; duplicate {
			return AssetCatalogResult{}, errCatalogBinding
		}
		seen[row.UID] = row
	}
	return c.export(seen, now)
}

func (c *AssetCatalog) export(rows map[string]catalogRow, now time.Time) (AssetCatalogResult, error) {
	r := c.registration
	x := assetExport{Schema: ingest.AssetInventorySchema, TenantID: r.TenantID, Region: r.Region, SourceID: r.Source.ID,
		Scope: r.Source.Scope, DataClass: r.DataClass, Revision: r.Revision, Mode: "full", Page: ingest.Page{Number: 1, Total: 1},
		StartedAt: r.WindowStart.UTC(), EndedAt: r.WindowEnd.UTC(), Records: make([]assetObservation, 0, len(rows))}
	unknown := 0
	for _, uid := range slices.Sorted(maps.Keys(rows)) {
		b, row := c.bindings[uid], rows[uid]
		nativeID, err := evidence.HashValue(struct{ Target, Format, Namespace, UID string }{r.TargetRef, r.Format, r.Namespace, uid})
		if err != nil {
			return AssetCatalogResult{}, errRuntime
		}
		eventID, err := evidence.HashValue(struct {
			NativeID   string
			ObservedAt time.Time
		}{nativeID, x.EndedAt})
		if err != nil {
			return AssetCatalogResult{}, errRuntime
		}
		if b.Kind == "unknown" {
			unknown++
		}
		x.Records = append(x.Records, assetObservation{AssetInventory: ingest.AssetInventory{NativeID: nativeID, Kind: b.Kind,
			Classification: b.Classification, OwnerRef: b.OwnerRef, Version: b.Version, Lifecycle: row.Lifecycle}, EventID: eventID, ObservedAt: x.EndedAt})
	}
	var err error
	x.BatchID, err = evidence.HashValue(x)
	if err != nil {
		return AssetCatalogResult{}, errRuntime
	}
	data, err := json.Marshal(x)
	if err != nil || len(data) > ingest.MaxRuntimeBytes {
		return AssetCatalogResult{}, errLimit
	}
	batch, err := ingest.NormalizeRuntime(c.route, data, now)
	if err != nil || len(batch.Observations) != len(x.Records) {
		return AssetCatalogResult{}, errRuntime
	}
	return AssetCatalogResult{Data: data, Assets: len(x.Records), UnknownKind: unknown}, nil
}
