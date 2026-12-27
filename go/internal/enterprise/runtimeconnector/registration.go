// Package runtimeconnector projects registered local OTLP traces and asset
// catalogs into runtime evidence. Its optional OTLP spool delivers only to a
// registered loopback receiver with persistent sequence acknowledgement.
package runtimeconnector

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const (
	RegistrationSchema = "catchclaw.otlp-tool-registration/v1"
	MaxDocumentBytes   = 1 << 20
)

// All outward-facing errors are fixed codes. Decoder diagnostics can include
// arbitrary attribute names, portions of arguments or other private content.
type reason string

func (e reason) Error() string { return string(e) }

const (
	errConfig     reason = "invalid_registration"
	errPolicy     reason = "invalid_policy"
	errDenied     reason = "source_not_authorized"
	errInactive   reason = "registration_inactive"
	errBinding    reason = "invalid_binding"
	errShape      reason = "invalid_otlp_trace_export"
	errLimit      reason = "document_limit_exceeded"
	errScope      reason = "resource_scope_mismatch"
	errAttributes reason = "invalid_attributes"
	errSpan       reason = "invalid_tool_span"
	errTime       reason = "span_outside_window"
	errUnbound    reason = "tool_binding_mismatch"
	errConflict   reason = "span_conflict"
	errMissing    reason = "registered_span_missing"
	errRuntime    reason = "runtime_projection_rejected"
)

// Registration is an independently maintained manifest for one export. The
// service namespace is the operator's exact tenant ID for this profile.
type Registration struct {
	Schema               string        `json:"schema"`
	TenantID             string        `json:"tenant_id"`
	Region               string        `json:"region"`
	DataClass            string        `json:"data_class"`
	Source               ingest.Source `json:"source"`
	Revision             string        `json:"source_revision"`
	ServiceName          string        `json:"service_name"`
	InstrumentationScope string        `json:"instrumentation_scope"`
	NotBefore            time.Time     `json:"not_before"`
	ExpiresAt            time.Time     `json:"expires_at"`
	Revoked              bool          `json:"revoked"`
	WindowStart          time.Time     `json:"window_start"`
	WindowEnd            time.Time     `json:"window_end"`
	Bindings             []Binding     `json:"bindings"`
}

// Binding comes from the operator's task records. Do not populate these
// fields from span names, free-form arguments or model-generated identifiers.
type Binding struct {
	TraceID       string          `json:"trace_id"`
	SpanID        string          `json:"span_id"`
	ToolName      string          `json:"tool_name"`
	Activity      ingest.Activity `json:"activity"`
	CorrelationID string          `json:"correlation_id,omitempty"`
	ProofRef      string          `json:"proof_ref"`
}

type Connector struct {
	route        ingest.Route
	registration Registration
	bindings     map[string]Binding
}

// Open checks both trusted documents before the caller reads the trace file.
// The policy is the runtime policy alone. No bearer tokens are needed.
func Open(policyJSON, registrationJSON []byte, now time.Time) (*Connector, error) {
	var p ingest.Policy
	var r Registration
	if _, ok := localDocument(policyJSON, &p); !ok {
		return nil, errPolicy
	}
	fields, valid := localDocument(registrationJSON, &r)
	_, explicitRevocation := fields["revoked"].(bool)
	if !valid || !explicitRevocation || r.Schema != RegistrationSchema ||
		!refs(r.Revision, r.ServiceName, r.InstrumentationScope, r.Source.AuthorityRef) ||
		r.NotBefore.IsZero() || !r.ExpiresAt.After(r.NotBefore) ||
		r.WindowStart.IsZero() || r.WindowStart.Before(r.NotBefore) || r.WindowEnd.Before(r.WindowStart) || !r.WindowEnd.Before(r.ExpiresAt) {
		return nil, errConfig
	}
	if !r.active(now) {
		return nil, errInactive
	}
	// Match the feed's normal policy checks without using its output directory.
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
	if err != nil || p.TenantID != r.TenantID || p.DataClass != r.DataClass || r.Source.Schema != ingest.ToolCallsSchema {
		return nil, errDenied
	}
	for _, s := range p.Sources {
		if s.ID == r.Source.ID && s != r.Source {
			return nil, errDenied
		}
		if s.AuthorityRef == r.Source.AuthorityRef {
			switch s.Schema {
			case ingest.BehaviorLedgerSchema, ingest.BusinessSchema, ingest.BehaviorGrantsSchema, ingest.ApprovalsSchema:
				return nil, errDenied
			}
		}
	}
	if len(r.Bindings) == 0 || len(r.Bindings) > ingest.MaxRuntimeRecords {
		return nil, errBinding
	}
	bindings := make(map[string]Binding, len(r.Bindings))
	for _, b := range r.Bindings {
		a := b.Activity
		if !refs(b.ToolName, b.ProofRef, a.TaskID, a.DeploymentID, a.ActorRef, a.Operation, a.Resource, a.ObjectRef) ||
			(b.CorrelationID != "" && !ingest.EvidenceReference(b.CorrelationID)) ||
			!validID(b.TraceID, 32) || !validID(b.SpanID, 16) {
			return nil, errBinding
		}
		b.TraceID, b.SpanID = strings.ToLower(b.TraceID), strings.ToLower(b.SpanID)
		key := b.TraceID + "/" + b.SpanID
		if _, known := bindings[key]; known {
			return nil, errBinding
		}
		bindings[key] = b
	}
	return &Connector{route: route, registration: r, bindings: bindings}, nil
}

func (r Registration) active(now time.Time) bool {
	return !now.IsZero() && !r.Revoked && !now.Before(r.WindowEnd) && now.Before(r.ExpiresAt)
}

func refs(values ...string) bool {
	for _, v := range values {
		if !ingest.EvidenceReference(v) {
			return false
		}
	}
	return true
}

func validID(s string, width int) bool {
	if len(s) != width || strings.Trim(s, "0") == "" {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
