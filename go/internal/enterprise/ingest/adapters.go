package ingest

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type record struct {
	eventID string
	at      *time.Time
	kind    string
	facts   json.RawMessage
	refs    []string
}

type adapter struct {
	schema  string
	records func(export) ([]record, error)
}

var localAdapters = []adapter{
	{DirectorySchema, directoryRecords},
	{AssetInventorySchema, assetInventoryRecords},
	{TasksSchema, taskRecords},
	{PermissionsSchema, permissionRecords},
	{ReportSchema, reportRecords},
	{ToolCallsSchema, toolCallRecords},
	{ApprovalsSchema, approvalRecords},
	{BusinessSchema, businessRecords},
	{BehaviorTasksSchema, behaviorTaskRecords},
	{BehaviorGrantsSchema, behaviorGrantRecords},
	{BehaviorInvocationsSchema, behaviorInvocationRecords},
	{BehaviorLedgerSchema, behaviorEffectRecords},
	{IngressAssetsSchema, ingressAssetRecords},
	{IngressGatewaySchema, ingressGatewayRecords},
	{IngressObserverSchema, ingressObserverRecords},
	{IngressCanarySchema, ingressCanaryRecords},
	{SupplyInventorySchema, supplyInventoryRecords},
	{SupplyRuntimeSchema, supplyRuntimeRecords},
	{SupplyAdvisorySchema, supplyAdvisoryRecords},
	{SupplyAdvisoryV2Schema, supplyAdvisoryV2Records},
	{SupplyBusinessSchema, supplyBusinessRecords},
}

func findAdapter(schema string, available []adapter) (adapter, error) {
	var match adapter
	for _, a := range available {
		if a.schema != schema {
			continue
		}
		if match.records != nil {
			return adapter{}, failure("ambiguous_format", "multiple adapters recognize this schema")
		}
		match = a
	}
	if match.records == nil {
		return adapter{}, failure("unsupported_format", "no adapter recognizes the export schema version")
	}
	return match, nil
}

type recordMetadata struct {
	EventID    string     `json:"event_id,omitempty"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
}

const DirectoryDeploymentKind = "deployment"

// DirectoryDeployment is the original agent-directory deployment contract.
// Its optional ownership expiry does not establish asset retirement.
type DirectoryDeployment struct {
	OwnerStatus  string     `json:"owner_status,omitempty"`
	Aliases      []string   `json:"trusted_aliases,omitempty"`
	ValidTo      *time.Time `json:"valid_to,omitempty"`
	DeploymentID string     `json:"deployment_id"`
	AssetRef     string     `json:"asset_ref"`
	OwnerRef     string     `json:"owner_ref,omitempty"`
	Release      string     `json:"release,omitempty"`
}

func (r DirectoryDeployment) Valid(at *time.Time) bool {
	if r.OwnerStatus != "" && r.OwnerStatus != "active" && r.OwnerStatus != "departed" && r.OwnerStatus != "unknown" {
		return false
	}
	for _, alias := range r.Aliases {
		if !present(alias) {
			return false
		}
	}
	if r.ValidTo != nil && (at == nil || !r.ValidTo.After(*at)) {
		return false
	}
	return present(r.DeploymentID) && present(r.AssetRef)
}

type actionRecord struct {
	DeploymentID     string `json:"deployment_id"`
	Resource         string `json:"resource"`
	Operation        string `json:"operation"`
	ApprovalRequired *bool  `json:"approval_required,omitempty"`
}

func (a actionRecord) valid() bool {
	return present(a.DeploymentID) && present(a.Resource) && present(a.Operation)
}

type taskRecord struct {
	recordMetadata
	actionRecord
	TaskID string `json:"task_id"`
}

type permissionRecord struct {
	recordMetadata
	actionRecord
}

func directoryRecords(x export) ([]record, error) {
	return projection(x, DirectoryDeploymentKind, func(r struct {
		recordMetadata
		DirectoryDeployment
	}) (recordMetadata, bool) {
		return r.recordMetadata, r.Valid(r.ObservedAt)
	})
}

func taskRecords(x export) ([]record, error) {
	return projection(x, "task_authorization", func(r taskRecord) (recordMetadata, bool) {
		return r.recordMetadata, r.valid() && present(r.TaskID)
	})
}

func permissionRecords(x export) ([]record, error) {
	return projection(x, "effective_permission", func(r permissionRecord) (recordMetadata, bool) {
		return r.recordMetadata, r.valid()
	})
}

func projection[T any](x export, kind string, validate func(T) (recordMetadata, bool)) ([]record, error) {
	if x.Records == nil || x.Report != nil {
		return nil, failure("invalid_export", "a records array is required for this format")
	}
	out := make([]record, 0, len(x.Records))
	for i, raw := range x.Records {
		var data T
		if err := decodeCanonical(raw, &data); err != nil {
			return nil, failure("invalid_record", fmt.Sprintf("record %d contains fields outside the contract", i+1))
		}
		meta, ok := validate(data)
		if !ok || (meta.EventID != "" && !present(meta.EventID)) || (meta.ObservedAt != nil && meta.ObservedAt.IsZero()) {
			return nil, failure("invalid_record", fmt.Sprintf("record %d is missing identity or has an invalid observation time", i+1))
		}
		// Canonicalize the allowlisted shape. Source metadata is stored on the
		// observation, leaving the facts usable independently by the next stage.
		var facts map[string]json.RawMessage
		if err := json.Unmarshal(raw, &facts); err != nil {
			return nil, err
		}
		delete(facts, "event_id")
		delete(facts, "observed_at")
		body, err := evidence.CanonicalValue(facts)
		if err != nil {
			return nil, err
		}
		out = append(out, record{eventID: meta.EventID, at: utc(meta.ObservedAt), kind: kind, facts: body})
	}
	return out, nil
}

func utc(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	normalized := value.UTC()
	return &normalized
}

func reportRecords(x export) ([]record, error) {
	if x.Records != nil || x.Report == nil {
		return nil, failure("invalid_export", "an inline normalized evidence bundle is required")
	}
	report, err := evidence.ParseBundle(x.Report)
	if err != nil {
		return nil, failure("invalid_report", "the normalized evidence bundle did not pass validation")
	}
	out := make([]record, 0, len(report.Items))
	for _, item := range report.Items {
		if item.Payload != nil && item.Payload.Ref != "" {
			return nil, failure("invalid_report", "only inline evidence payloads can be imported")
		}
		var observed *time.Time
		if item.CapturedAt != "" {
			t, err := time.Parse(time.RFC3339, item.CapturedAt)
			if err != nil || t.IsZero() {
				return nil, failure("invalid_report", "evidence observation time is invalid")
			}
			observed = utc(&t)
		}
		facts, err := json.Marshal(struct {
			Kind      string `json:"evidence_kind"`
			Component string `json:"component_ref,omitempty"`
			Outcome   string `json:"reported_outcome,omitempty"`
		}{item.Kind, item.Component, item.Outcome})
		if err != nil {
			return nil, err
		}
		out = append(out, record{eventID: item.ID, at: observed, kind: "acceptance_evidence", facts: facts, refs: []string{item.ID}})
	}
	return out, nil
}
