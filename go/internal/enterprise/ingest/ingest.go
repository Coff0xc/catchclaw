// Package ingest normalizes operator-authorized exports without contacting their sources.
package ingest

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	PolicySchema      = "catchclaw.import-policy/v1"
	DirectorySchema   = "catchclaw.agent-directory-export/v1"
	TasksSchema       = "catchclaw.task-authorization-export/v1"
	PermissionsSchema = "catchclaw.effective-permissions-export/v1"
	ReportSchema      = "catchclaw.acceptance-report-export/v1"
	ToolCallsSchema   = "catchclaw.otel-tool-calls-export/v1"
	ApprovalsSchema   = "catchclaw.approval-events-export/v1"
	BusinessSchema    = "catchclaw.business-outcomes-export/v1"
	SourceRunSchema   = "catchclaw.source-run/v1"
	ObservationSchema = "catchclaw.observation/v1"
	MaxInputBytes     = 8 << 20
)

type Failure struct {
	Code   string
	Detail string
}

func (e *Failure) Error() string { return e.Code + ": " + e.Detail }

func failure(code, detail string) error { return &Failure{Code: code, Detail: detail} }

type Scope struct {
	Environment string `json:"environment"`
	Connector   string `json:"connector"`
}

func (s Scope) valid() bool { return present(s.Environment) && present(s.Connector) }

type Source struct {
	ID           string `json:"source_id"`
	Schema       string `json:"schema"`
	Scope        Scope  `json:"scope"`
	AuthorityRef string `json:"authority_ref,omitempty"`
}

type CaseOwner struct {
	Scope    Scope  `json:"scope"`
	OwnerRef string `json:"owner_ref"`
}

type VerificationReviewer struct {
	Scope       Scope  `json:"scope"`
	ReviewerRef string `json:"reviewer_ref"`
}

func (p Policy) ReviewerFor(scope Scope) string {
	for _, reviewer := range p.VerificationReviewers {
		if reviewer.Scope == scope {
			return reviewer.ReviewerRef
		}
	}
	return ""
}

func (p Policy) CaseOwnerFor(scope Scope) string {
	for _, entry := range p.CaseOwners {
		if entry.Scope == scope {
			return entry.OwnerRef
		}
	}
	return ""
}

// Policy is provided by the local operator. Import records cannot set its scope.
type Policy struct {
	Schema                string                 `json:"schema"`
	TenantID              string                 `json:"tenant_id"`
	Region                string                 `json:"region"`
	Purpose               string                 `json:"purpose"`
	DataClass             string                 `json:"data_class"`
	OutputDir             string                 `json:"output_dir"`
	Sources               []Source               `json:"sources"`
	CaseOwners            []CaseOwner            `json:"case_owners,omitempty"`
	VerificationReviewers []VerificationReviewer `json:"verification_reviewers,omitempty"`
}

func ParsePolicy(data []byte) (Policy, error) {
	var p Policy
	if err := DecodeDocument(data, &p); err != nil {
		return p, failure("invalid_policy", "policy must be a valid import policy JSON object")
	}
	if p.Schema != PolicySchema || !present(p.TenantID) || !present(p.Region) || !present(p.OutputDir) || len(p.Sources) == 0 {
		return p, failure("invalid_policy", "policy requires a tenant, region, output directory and sources")
	}
	seen := make(map[string]bool, len(p.Sources))
	for _, source := range p.Sources {
		if !present(source.ID) || !present(source.Schema) || !source.Scope.valid() || seen[source.ID] {
			return p, failure("invalid_policy", "sources require unique IDs, a format, environment and connector")
		}
		if source.AuthorityRef != "" && !EvidenceReference(source.AuthorityRef) {
			return p, failure("invalid_policy", "source authority must be an opaque identifier")
		}
		seen[source.ID] = true
	}
	owners := make(map[Scope]bool, len(p.CaseOwners))
	for _, entry := range p.CaseOwners {
		if !entry.Scope.valid() || !present(entry.OwnerRef) || owners[entry.Scope] {
			return p, failure("invalid_policy", "case owners require unique scopes and nonempty owner references")
		}
		owners[entry.Scope] = true
	}
	reviewers := make(map[Scope]bool, len(p.VerificationReviewers))
	for _, entry := range p.VerificationReviewers {
		if !entry.Scope.valid() || !present(entry.ReviewerRef) || reviewers[entry.Scope] || entry.ReviewerRef == "local_assessor" {
			return p, failure("invalid_policy", "verification reviewers require unique scopes and a reviewer identity")
		}
		reviewers[entry.Scope] = true
	}
	return p, nil
}

type Route struct {
	tenantID, region, dataClass, purpose string
	source                               Source
}

// Authorize rejects an unconfigured destination before the CLI opens a report.
func (p Policy) Authorize(sourceID, destinationRegion string) (Route, error) {
	if p.Schema != PolicySchema || !present(p.TenantID) || !present(p.Region) {
		return Route{}, failure("invalid_policy", "authorized tenant and region are required")
	}
	if p.DataClass != "synthetic" || p.Purpose != "risk_assessment" {
		return Route{}, failure("use_denied", "the local import supports synthetic risk assessment data")
	}
	return p.registeredRoute(sourceID, destinationRegion)
}

func (p Policy) registeredRoute(sourceID, destinationRegion string) (Route, error) {
	if destinationRegion != p.Region {
		return Route{}, failure("region_denied", "destination region is outside the configured route")
	}
	var selected *Source
	for _, src := range p.Sources {
		if src.ID != sourceID {
			continue
		}
		if selected != nil || !present(src.Schema) || !src.Scope.valid() || !present(src.ID) {
			return Route{}, failure("invalid_policy", "source registration is invalid")
		}
		selected = &src
	}
	if selected == nil {
		return Route{}, failure("source_denied", "source is not registered")
	}
	return Route{p.TenantID, p.Region, p.DataClass, p.Purpose, *selected}, nil
}

const ReadOnlyPilotPurpose = "read_only_pilot"

// NormalizePilotExport is used with registrations from the independent pilot
// contract. The returned evidence stays in memory for offline CRM verification.
func NormalizePilotExport(p Policy, sourceID string, data []byte, availableAt time.Time) (Batch, error) {
	if p.Schema != PolicySchema || !present(p.TenantID) || !present(p.Region) ||
		p.Purpose != ReadOnlyPilotPurpose || (p.DataClass != "field" && p.DataClass != "synthetic") {
		return Batch{}, failure("use_denied", "read-only pilot scope is required")
	}
	route, err := p.registeredRoute(sourceID, p.Region)
	if err != nil {
		return Batch{}, err
	}
	switch route.source.Schema {
	case DirectorySchema, TasksSchema, PermissionsSchema, ToolCallsSchema, ApprovalsSchema, BusinessSchema:
		return Normalize(route, data, availableAt)
	default:
		return Batch{}, failure("source_denied", "format is outside the read-only CRM pilot")
	}
}

type Page struct {
	Number int `json:"number"`
	Total  int `json:"total"`
}

type SourceRun struct {
	Schema       string     `json:"schema"`
	RunID        string     `json:"run_id"`
	TenantID     string     `json:"tenant_id"`
	Region       string     `json:"region"`
	SourceID     string     `json:"source_id"`
	Scope        Scope      `json:"scope"`
	Format       string     `json:"format"`
	BatchID      string     `json:"batch_id"`
	Mode         string     `json:"mode"`
	Cursor       string     `json:"cursor,omitempty"`
	Page         *Page      `json:"page,omitempty"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	Completeness string     `json:"completeness"`
	Sampling     string     `json:"sampling,omitempty"`
	Errors       []string   `json:"errors,omitempty"`
	Purpose      string     `json:"purpose"`
	DataClass    string     `json:"data_class"`
	InputDigest  string     `json:"input_digest"`
}

type Lineage struct {
	Format   string `json:"format"`
	Identity string `json:"identity"`
	Trust    string `json:"trust"`
}

type Observation struct {
	Schema          string          `json:"schema"`
	ID              string          `json:"observation_id"`
	SourceRunID     string          `json:"source_run_id"`
	ExternalEventID string          `json:"external_event_id,omitempty"`
	Revision        string          `json:"source_revision"`
	ObservedAt      *time.Time      `json:"observed_at,omitempty"`
	IngestedAt      time.Time       `json:"ingested_at"`
	Scope           Scope           `json:"scope"`
	Kind            string          `json:"kind"`
	Facts           json.RawMessage `json:"facts"`
	EvidenceRefs    []string        `json:"evidence_refs,omitempty"`
	Redaction       string          `json:"redaction"`
	Lineage         Lineage         `json:"lineage"`
}

type Batch struct {
	Run          SourceRun     `json:"source_run"`
	Observations []Observation `json:"observations"`
}

// ObservationContentDigest binds the immutable facts of a normalized
// observation to its effective clock and kind. A repeat export may have a
// different run and receiver clock. Keep this encoding identical to the
// existing durable receiver event fingerprint.
func ObservationContentDigest(obs Observation) (string, error) {
	raw, err := json.Marshal(struct {
		Kind  string
		At    *time.Time
		Facts json.RawMessage
	}{obs.Kind, obs.ObservedAt, obs.Facts})
	if err != nil {
		return "", err
	}
	return evidence.HashBytes(raw), nil
}

type export struct {
	Schema    string            `json:"schema"`
	TenantID  string            `json:"tenant_id"`
	Region    string            `json:"region"`
	SourceID  string            `json:"source_id"`
	Scope     Scope             `json:"scope"`
	DataClass string            `json:"data_class"`
	BatchID   string            `json:"batch_id"`
	Revision  string            `json:"source_revision"`
	Mode      string            `json:"mode"`
	Cursor    string            `json:"cursor,omitempty"`
	Page      *Page             `json:"page,omitempty"`
	StartedAt *time.Time        `json:"started_at,omitempty"`
	EndedAt   *time.Time        `json:"ended_at,omitempty"`
	Sampling  string            `json:"sampling,omitempty"`
	Records   []json.RawMessage `json:"records,omitempty"`
	Report    json.RawMessage   `json:"report,omitempty"`
}

// Normalize applies the registered adapter to one offline export. Replays of a
// source batch and page have the same run ID and never advance a partial cursor.
func Normalize(route Route, data []byte, now time.Time) (Batch, error) {
	if route.source.Schema == AssetInventorySchema {
		return Batch{}, failure("use_denied", "asset inventory requires runtime normalization")
	}
	return normalize(route, data, now)
}

func normalize(route Route, data []byte, now time.Time) (Batch, error) {
	if route.tenantID == "" || now.IsZero() {
		return Batch{}, failure("invalid_context", "an authorized route and ingestion time are required")
	}
	canonical, err := checkedJSON(data)
	if err != nil {
		return Batch{}, err
	}
	var header struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(canonical, &header); err != nil {
		return Batch{}, failure("invalid_export", "expected a versioned export object")
	}
	if header.Schema == SupplyAdvisoryV2Schema && route.purpose != SupplyReviewPurpose {
		return Batch{}, failure("format_denied", "advisory v2 requires the local supply review route")
	}
	selected, err := findAdapter(header.Schema, localAdapters)
	if err != nil {
		return Batch{}, err
	}
	if selected.schema != route.source.Schema {
		return Batch{}, failure("format_denied", "format differs from the source registration")
	}
	if selected.schema == AssetInventorySchema && (route.purpose != RuntimePurpose || !EvidenceReference(route.source.AuthorityRef)) {
		return Batch{}, failure("use_denied", "asset inventory requires a registered runtime authority")
	}
	var x export
	if err := decodeCanonical(canonical, &x); err != nil {
		return Batch{}, failure("invalid_export", "export fields do not match the input contract")
	}
	if err := x.validate(route); err != nil {
		return Batch{}, err
	}
	if err := validateBehaviorAmounts(data, header.Schema); err != nil {
		return Batch{}, err
	}
	run, err := makeRun(route, x, evidence.HashBytes(canonical))
	if err != nil {
		return Batch{}, err
	}
	records, err := selected.records(x)
	if err != nil {
		return Batch{}, err
	}
	observations, err := observationsFor(route, run, x.Revision, records, now.UTC())
	if err != nil {
		return Batch{}, err
	}
	return Batch{run, observations}, nil
}

func (x export) validate(route Route) error {
	switch {
	case x.TenantID != route.tenantID:
		return failure("tenant_mismatch", "export tenant differs from the authorized tenant")
	case x.Region != route.region:
		return failure("region_denied", "export region differs from the authorized region")
	case x.SourceID != route.source.ID || x.Scope != route.source.Scope:
		return failure("source_mismatch", "export source or scope differs from the registration")
	case x.DataClass != route.dataClass:
		return failure("use_denied", "export data class differs from the authorized class")
	case !present(x.BatchID) || !present(x.Revision) || (x.Mode != "full" && x.Mode != "delta"):
		return failure("invalid_export", "batch ID, revision and full or delta mode are required")
	case x.Page != nil && (x.Page.Total < 1 || x.Page.Number < 1 || x.Page.Number > x.Page.Total):
		return failure("invalid_export", "page number and total are inconsistent")
	case !validSampling(x.Schema, x.Sampling):
		return failure("invalid_export", "only tool exports declare sampling as all, sampled or unknown")
	case x.StartedAt != nil && x.StartedAt.IsZero(), x.EndedAt != nil && x.EndedAt.IsZero(),
		x.StartedAt != nil && x.EndedAt != nil && x.StartedAt.After(*x.EndedAt):
		return failure("invalid_export", "export timestamps are inconsistent")
	}
	return nil
}

func makeRun(route Route, x export, digest string) (SourceRun, error) {
	page := 0
	if x.Page != nil {
		page = x.Page.Number
	}
	id, err := evidence.HashValue(struct {
		Tenant, Region, Source, Batch string
		Scope                         Scope
		Page                          int
	}{route.tenantID, route.region, route.source.ID, x.BatchID, route.source.Scope, page})
	if err != nil {
		return SourceRun{}, err
	}
	run := SourceRun{
		Schema: SourceRunSchema, RunID: id, TenantID: route.tenantID, Region: route.region, SourceID: route.source.ID, Scope: route.source.Scope,
		Format: x.Schema, BatchID: x.BatchID, Mode: x.Mode, Page: x.Page, StartedAt: x.StartedAt, EndedAt: x.EndedAt, Purpose: route.purpose,
		DataClass: route.dataClass, InputDigest: digest, Sampling: x.Sampling,
	}
	switch {
	case x.Page == nil:
		run.Completeness = "unknown"
		run.Errors = []string{"pagination_unknown"}
	case x.Page.Total != 1:
		run.Completeness = "partial"
		run.Errors = []string{"partial_page"}
	default:
		run.Completeness = "complete"
		run.Cursor = x.Cursor
	}
	return run, nil
}

func observationsFor(route Route, run SourceRun, revision string, records []record, now time.Time) ([]Observation, error) {
	seen := make(map[string]Observation, len(records))
	for _, rec := range records {
		item := Observation{
			Schema: ObservationSchema, SourceRunID: run.RunID, ExternalEventID: rec.eventID, Revision: revision,
			ObservedAt: rec.at, IngestedAt: now, Scope: run.Scope, Kind: rec.kind, Facts: rec.facts, EvidenceRefs: rec.refs,
			Redaction: "allowlisted_fields", Lineage: Lineage{Format: run.Format, Trust: "reported", Identity: "external"},
		}
		key := rec.eventID
		if key == "" {
			item.Lineage.Identity = "content"
			factID, err := evidence.HashValue(struct {
				Kind  string
				Facts json.RawMessage
				At    *time.Time
			}{rec.kind, rec.facts, rec.at})
			if err != nil {
				return nil, err
			}
			key = factID
		}
		id, err := evidence.HashValue(struct {
			Tenant, Region, Source, Revision, Identity, Key string
			Scope                                           Scope
		}{
			route.tenantID, route.region, route.source.ID, revision, item.Lineage.Identity, key, route.source.Scope,
		})
		if err != nil {
			return nil, err
		}
		item.ID = id
		if existing, ok := seen[id]; ok {
			if !bytes.Equal(item.Facts, existing.Facts) || !sameTime(item.ObservedAt, existing.ObservedAt) || !slices.Equal(item.EvidenceRefs, existing.EvidenceRefs) {
				return nil, failure("observation_conflict", "an event in this revision has inconsistent facts")
			}
			continue
		}
		seen[id] = item
	}
	out := make([]Observation, 0, len(seen))
	for _, item := range seen {
		out = append(out, item)
	}
	slices.SortFunc(out, func(a, b Observation) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

func present(v string) bool { return v != "" && strings.TrimSpace(v) == v }

func ReadBounded(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, MaxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxInputBytes {
		return nil, failure("input_too_large", "file exceeds the local import size limit")
	}
	return data, nil
}

func checkedJSON(data []byte) ([]byte, error) {
	if len(data) > MaxInputBytes {
		return nil, failure("input_too_large", "file exceeds the local import size limit")
	}
	canonical, err := evidence.Canonical(data)
	if err != nil {
		return nil, failure("invalid_export", "JSON is malformed or ambiguous")
	}
	return canonical, nil
}

// DecodeDocument reads one bounded, unambiguous local JSON document.
func DecodeDocument(data []byte, target any) error {
	if plainCanonicalJSON(data) {
		return decodeCanonical(data, target)
	}
	if !json.Valid(data) {
		return failure("invalid_export", "expected one JSON document")
	}
	canonical, err := checkedJSON(data)
	if err != nil {
		return err
	}
	return decodeCanonical(canonical, target)
}

func decodeCanonical(data []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(target)
}
