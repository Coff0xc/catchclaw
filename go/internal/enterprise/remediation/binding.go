package remediation

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	BindingSnapshotSchema = "catchclaw.direct-binding-snapshot/v1"
	BindingCheckSchema    = "catchclaw.binding-check/v1"
)

// BindingSnapshot is a full, independent observation of direct bindings.
// An effective permission alone never identifies the binding that granted it.
type BindingSnapshot struct {
	Schema            string            `json:"schema"`
	DataClass         string            `json:"data_class"`
	Scope             risk.Scope        `json:"scope"`
	SourceID          string            `json:"source_id"`
	BatchID           string            `json:"batch_id"`
	PlanRef           string            `json:"plan_ref"`
	ChangeID          string            `json:"change_id"`
	EffectiveRevision string            `json:"effective_revision"`
	ObservedAt        time.Time         `json:"observed_at"`
	AvailableAt       time.Time         `json:"available_at"`
	Complete          bool              `json:"complete"`
	Bindings          []ObservedBinding `json:"bindings"`
}

type ObservedBinding struct {
	DeploymentID  string `json:"deployment_id"`
	Release       string `json:"release"`
	Binding       string `json:"binding"`
	ObservationID string `json:"observation_id"`
}

// ChangeAnchor carries only the preconditions of the scoped change receipt.
// It grants no authority to apply a difference or close a case.
type ChangeAnchor struct {
	PlanRef, ChangeID, EffectiveRevision, ExecutorRef string
	ExecutedAt                                        time.Time
}

type BindingResult struct {
	DeploymentID  string   `json:"deployment_id"`
	DeploymentKey string   `json:"deployment_key"`
	Release       string   `json:"release"`
	Expected      string   `json:"expected"`
	Observed      string   `json:"observed,omitempty"`
	State         string   `json:"state"`
	Reason        string   `json:"reason_code"`
	Evidence      []string `json:"evidence"`
}

type BindingCheck struct {
	Schema           string               `json:"schema"`
	ID               string               `json:"check_id,omitempty"`
	Mode             string               `json:"mode"`
	ReadOnly         bool                 `json:"read_only"`
	Scope            risk.Scope           `json:"scope"`
	At               time.Time            `json:"at"`
	PlanRef          string               `json:"plan_ref"`
	CaseID           string               `json:"case_id"`
	CaseRevision     uint64               `json:"case_revision"`
	ChangeID         string               `json:"change_id"`
	ExecutedAt       time.Time            `json:"executed_at"`
	BaselineRevision string               `json:"baseline_revision"`
	ExpectedRevision string               `json:"expected_revision"`
	Directory        []inventory.Coverage `json:"directory"`
	Approved         exposure.TableStatus `json:"approved"`
	Effective        exposure.TableStatus `json:"effective"`
	BindingSource    string               `json:"binding_source"`
	BindingAuthority string               `json:"binding_authority"`
	BindingBatch     string               `json:"binding_batch"`
	BindingRevision  string               `json:"binding_revision"`
	BindingDigest    string               `json:"binding_digest"`
	ObservedAt       time.Time            `json:"observed_at"`
	AvailableAt      time.Time            `json:"available_at"`
	AllowedFields    []string             `json:"allowed_fields"`
	State            string               `json:"state"`
	Reason           string               `json:"reason_code"`
	Results          []BindingResult      `json:"results"`
	// Null means a safe comparison was impossible. Only a proven empty
	// difference is represented by an empty array.
	BindingChanges []BindingChange `json:"binding_changes"`
}

func readBindings(raw []byte, scope risk.Scope, policy ingest.Policy, change ChangeAnchor) (BindingSnapshot, string, error) {
	var b BindingSnapshot
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &b) != nil ||
		b.Schema != BindingSnapshotSchema || b.DataClass != "synthetic" || b.Scope != scope || b.PlanRef != change.PlanRef || b.ChangeID != change.ChangeID ||
		!ingest.EvidenceReference(b.SourceID) || !ingest.EvidenceReference(b.BatchID) || !ingest.EvidenceReference(b.EffectiveRevision) ||
		b.ObservedAt.IsZero() || b.AvailableAt.Before(b.ObservedAt) || b.Bindings == nil {
		return b, "", errors.New("expected a scoped synthetic binding snapshot for this change")
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(b)
	if err != nil || typedErr != nil || wire != typed {
		return b, "", errors.New("binding snapshot requires exact fields and canonical timestamps")
	}
	if _, err := policy.Authorize(b.SourceID, scope.Region); err != nil {
		return b, "", err
	}
	var authority string
	for _, s := range policy.Sources {
		if s.Scope.Environment != scope.Environment || s.Scope.Connector != scope.Connector || s.Schema != BindingSnapshotSchema {
			continue
		}
		if s.ID != b.SourceID || authority != "" || !ingest.EvidenceReference(s.AuthorityRef) {
			return b, "", errors.New("one independent binding source must be registered in this scope")
		}
		authority = s.AuthorityRef
	}
	if authority == "" || strings.EqualFold(authority, change.ExecutorRef) || strings.EqualFold(b.SourceID, change.ExecutorRef) {
		return b, "", errors.New("binding source must be independent of the change executor")
	}
	for _, s := range policy.Sources {
		if s.Scope.Environment != scope.Environment || s.Scope.Connector != scope.Connector {
			continue
		}
		if s.ID != b.SourceID && (strings.EqualFold(authority, s.ID) || strings.EqualFold(authority, s.AuthorityRef) ||
			strings.EqualFold(b.SourceID, s.ID) || strings.EqualFold(b.SourceID, s.AuthorityRef)) {
			return b, "", errors.New("binding authority overlaps another registered source")
		}
	}
	for _, row := range b.Bindings {
		if !ingest.EvidenceReference(row.DeploymentID) || !ingest.EvidenceReference(row.Release) ||
			!ingest.EvidenceReference(row.Binding) || !ingest.EvidenceReference(row.ObservationID) {
			return b, "", errors.New("binding rows require opaque deployment, release, binding and observation references")
		}
	}
	return b, authority, nil
}
