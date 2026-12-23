package ingest

import (
	"encoding/hex"
	"strings"
	"time"
)

const (
	ToolCallKind = "tool_call"
	ApprovalKind = "approval_event"
	BusinessKind = "business_outcome"
)

// Activity identifies an action using references from a shared synthetic scope.
type Activity struct {
	DeploymentID string `json:"deployment_id"`
	ActorRef     string `json:"actor_ref"`
	TaskID       string `json:"task_id"`
	Resource     string `json:"resource"`
	ObjectRef    string `json:"object_ref"`
	Operation    string `json:"operation"`
}

func (a Activity) valid() bool {
	return present(a.DeploymentID) && present(a.ActorRef) && present(a.TaskID) && present(a.Resource) &&
		present(a.ObjectRef) && present(a.Operation) && !strings.ContainsAny(a.Resource+a.ObjectRef+a.Operation, "*?")
}

type ToolCall struct {
	Activity
	TraceID       string        `json:"trace_id"`
	SpanID        string        `json:"span_id"`
	SpanOperation string        `json:"gen_ai.operation.name"`
	ModelCallID   string        `json:"gen_ai.tool.call.id,omitempty"`
	CorrelationID string        `json:"correlation_id,omitempty"`
	Probe         *ProbeBinding `json:"probe,omitempty"`
	Decision      string        `json:"tool_decision,omitempty"`
}

// ProbeBinding identifies the configuration exercised by a synthetic replay.
type ProbeBinding struct {
	ChangeID          string `json:"change_id"`
	EffectiveRevision string `json:"effective_revision"`
	DeploymentRelease string `json:"deployment_release"`
}

func (p ProbeBinding) valid() bool {
	return present(p.ChangeID) && present(p.EffectiveRevision) && present(p.DeploymentRelease)
}

type ApprovalEvent struct {
	Activity
	CorrelationID string     `json:"correlation_id"`
	ApproverRef   string     `json:"approver_ref"`
	Decision      string     `json:"decision"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
}

type BusinessOutcome struct {
	Activity
	CorrelationID string        `json:"correlation_id"`
	Outcome       string        `json:"outcome"`
	Probe         *ProbeBinding `json:"probe,omitempty"`
}

func toolCallRecords(x export) ([]record, error) {
	type toolRecord struct {
		ToolCall
		ObservedAt *time.Time `json:"observed_at,omitempty"`
	}
	return projection(x, ToolCallKind, func(r toolRecord) (recordMetadata, bool) {
		return recordMetadata{EventID: r.TraceID + "/" + r.SpanID, ObservedAt: r.ObservedAt},
			r.valid() && r.SpanOperation == "execute_tool" && validID(r.TraceID, 32) && validID(r.SpanID, 16) &&
				(r.CorrelationID == "" || present(r.CorrelationID)) && (r.ModelCallID == "" || present(r.ModelCallID)) &&
				((r.Probe == nil && r.Decision == "") || (r.Probe != nil && r.Probe.valid() && present(r.CorrelationID) && (r.Decision == "allowed" || r.Decision == "denied")))
	})
}

func approvalRecords(x export) ([]record, error) {
	type approvalRecord struct {
		recordMetadata
		ApprovalEvent
	}
	return projection(x, ApprovalKind, func(r approvalRecord) (recordMetadata, bool) {
		validExpiry := r.ExpiresAt != nil && !r.ExpiresAt.IsZero() && (r.ObservedAt == nil || r.ExpiresAt.After(*r.ObservedAt))
		return r.recordMetadata, r.valid() && present(r.EventID) && present(r.CorrelationID) && present(r.ApproverRef) &&
			((r.Decision == "approved" && validExpiry) || (r.Decision == "denied" && r.ExpiresAt == nil))
	})
}

func businessRecords(x export) ([]record, error) {
	type businessRecord struct {
		recordMetadata
		BusinessOutcome
	}
	return projection(x, BusinessKind, func(r businessRecord) (recordMetadata, bool) {
		return r.recordMetadata, r.valid() && present(r.EventID) && present(r.CorrelationID) &&
			(r.Probe == nil || r.Probe.valid()) && (r.Outcome == "committed" || r.Outcome == "no_effect" || (r.Outcome == "completed_read" && r.Operation == "read"))
	})
}

func validID(id string, width int) bool {
	if len(id) != width || strings.ToLower(id) != id || strings.Trim(id, "0") == "" {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func validSampling(schema, sampling string) bool {
	if schema == ToolCallsSchema || schema == BehaviorInvocationsSchema {
		return sampling == "all" || sampling == "sampled" || sampling == "unknown"
	}
	return sampling == ""
}
