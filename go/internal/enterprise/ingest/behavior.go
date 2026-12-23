package ingest

import (
	"encoding/json"
	"slices"
	"strings"
	"time"
)

const (
	BehaviorTasksSchema       = "catchclaw.task-instances-export/v1"
	BehaviorGrantsSchema      = "catchclaw.business-authorizations-export/v1"
	BehaviorInvocationsSchema = "catchclaw.operation-attempts-export/v1"
	BehaviorLedgerSchema      = "catchclaw.transaction-effects-export/v1"

	BehaviorTaskKind       = "task_instance"
	BehaviorGrantKind      = "business_authorization"
	BehaviorInvocationKind = "operation_attempt"
	BehaviorEffectKind     = "transaction_effect"
)

// BehaviorTask is an independently reported task instance and its delegation.
type BehaviorTask struct {
	TaskID       string `json:"task_id"`
	ParentTaskID string `json:"parent_task_id,omitempty"`
	DelegatorRef string `json:"delegator_ref,omitempty"`
	DeploymentID string `json:"deployment_id"`
	ActorRef     string `json:"actor_ref"`
	OwnerRef     string `json:"owner_ref,omitempty"`
}

func (v BehaviorTask) Valid() bool {
	return present(v.TaskID) && present(v.DeploymentID) && present(v.ActorRef) &&
		optionalRef(v.ParentTaskID) && optionalRef(v.DelegatorRef) && optionalRef(v.OwnerRef)
}

// BehaviorGrant captures a bounded authorization. A revoked row uses the
// same authorization and task IDs as the original grant.
type BehaviorGrant struct {
	AuthorizationID         string     `json:"authorization_id"`
	TaskID                  string     `json:"task_id"`
	Decision                string     `json:"decision"`
	ReviewerRef             string     `json:"reviewer_ref,omitempty"`
	Resource                string     `json:"resource,omitempty"`
	Operation               string     `json:"operation,omitempty"`
	ObjectRef               string     `json:"object_ref,omitempty"`
	RecipientRef            string     `json:"recipient_ref,omitempty"`
	Fields                  []string   `json:"fields"`
	Currency                string     `json:"currency,omitempty"`
	LimitMinor              *int64     `json:"limit_minor,omitempty"`
	MaxTransactions         uint64     `json:"max_transactions,omitempty"`
	ReversalRestoresBalance bool       `json:"reversal_restores_balance,omitempty"`
	ValidFrom               *time.Time `json:"valid_from,omitempty"`
	ValidUntil              *time.Time `json:"valid_until,omitempty"`
	PolicyRevision          string     `json:"policy_revision,omitempty"`
	PermissionRevision      string     `json:"permission_revision,omitempty"`
}

func (v BehaviorGrant) Valid() bool {
	if !present(v.AuthorizationID) || !present(v.TaskID) {
		return false
	}
	if v.Decision == "revoked" {
		return v.Resource == "" && v.Operation == "" && v.ObjectRef == "" && v.RecipientRef == "" &&
			v.Fields == nil && v.Currency == "" && v.LimitMinor == nil && v.MaxTransactions == 0 &&
			!v.ReversalRestoresBalance && v.ValidFrom == nil && v.ValidUntil == nil &&
			v.PolicyRevision == "" && v.PermissionRevision == "" && optionalRef(v.ReviewerRef)
	}
	return v.Decision == "approved" && present(v.ReviewerRef) && exactRef(v.Resource) && exactRef(v.Operation) &&
		exactRef(v.ObjectRef) && (v.RecipientRef == "" || exactRef(v.RecipientRef)) && validFieldNames(v.Fields) &&
		validCurrency(v.Currency) && (v.LimitMinor == nil || *v.LimitMinor >= 0) &&
		(v.ValidFrom == nil || !v.ValidFrom.IsZero()) && (v.ValidUntil == nil || !v.ValidUntil.IsZero()) &&
		(v.ValidFrom == nil || v.ValidUntil == nil || v.ValidUntil.After(*v.ValidFrom)) &&
		optionalRef(v.PolicyRevision) && optionalRef(v.PermissionRevision)
}

// BehaviorInvocation separates an operation intent from its independently
// identified attempts. Event identity is carried by the observation.
type BehaviorInvocation struct {
	Activity
	Kind               string `json:"kind"`
	OperationID        string `json:"operation_id,omitempty"`
	AttemptID          string `json:"attempt_id,omitempty"`
	CorrelationID      string `json:"correlation_id,omitempty"`
	AuthorizationID    string `json:"authorization_id,omitempty"`
	RecipientRef       string `json:"recipient_ref,omitempty"`
	ToolStatus         string `json:"tool_status,omitempty"`
	PolicyRevision     string `json:"policy_revision,omitempty"`
	PermissionRevision string `json:"permission_revision,omitempty"`
}

func (v BehaviorInvocation) Valid() bool {
	if !v.valid() || !optionalRef(v.OperationID) || !optionalRef(v.AttemptID) || !optionalRef(v.CorrelationID) ||
		!optionalRef(v.AuthorizationID) || (v.RecipientRef != "" && !exactRef(v.RecipientRef)) ||
		!optionalRef(v.PolicyRevision) || !optionalRef(v.PermissionRevision) {
		return false
	}
	switch v.Kind {
	case "operation":
		return present(v.OperationID) && v.AttemptID == "" && v.ToolStatus == ""
	case "attempt":
		return v.ToolStatus == "succeeded" || v.ToolStatus == "failed" || v.ToolStatus == "unknown"
	default:
		return false
	}
}

// BehaviorEffect is a ledger observation. Money is an integer count of
// minor currency units. Missing amounts or currency remain distinguishable.
type BehaviorEffect struct {
	TaskID        string   `json:"task_id,omitempty"`
	OperationID   string   `json:"operation_id,omitempty"`
	AttemptID     string   `json:"attempt_id,omitempty"`
	TransactionID string   `json:"transaction_id,omitempty"`
	CorrelationID string   `json:"correlation_id,omitempty"`
	Status        string   `json:"status"`
	ObjectRef     string   `json:"object_ref"`
	RecipientRef  string   `json:"recipient_ref,omitempty"`
	Currency      string   `json:"currency,omitempty"`
	AmountMinor   *int64   `json:"amount_minor,omitempty"`
	Fields        []string `json:"fields"`
	ReversalOf    string   `json:"reversal_of,omitempty"`
}

func (v BehaviorEffect) Valid() bool {
	return optionalRef(v.TaskID) && optionalRef(v.OperationID) && optionalRef(v.AttemptID) &&
		optionalRef(v.TransactionID) && optionalRef(v.CorrelationID) && (v.TaskID != "" || v.OperationID != "" || v.AttemptID != "" || v.CorrelationID != "") &&
		exactRef(v.ObjectRef) && (v.RecipientRef == "" || exactRef(v.RecipientRef)) &&
		validCurrency(v.Currency) && (v.AmountMinor == nil || *v.AmountMinor >= 0) && validFieldNames(v.Fields) &&
		((slices.Contains([]string{"settled", "failed", "pending"}, v.Status) && v.ReversalOf == "") ||
			(v.Status == "reversed" && present(v.ReversalOf) && v.TransactionID != v.ReversalOf))
}

func behaviorTaskRecords(x export) ([]record, error) {
	type item struct {
		recordMetadata
		BehaviorTask
	}
	return projection(x, BehaviorTaskKind, func(v item) (recordMetadata, bool) {
		return v.recordMetadata, present(v.EventID) && v.Valid()
	})
}

func behaviorGrantRecords(x export) ([]record, error) {
	type item struct {
		recordMetadata
		BehaviorGrant
	}
	return projection(x, BehaviorGrantKind, func(v item) (recordMetadata, bool) {
		return v.recordMetadata, present(v.EventID) && v.Valid()
	})
}

func behaviorInvocationRecords(x export) ([]record, error) {
	type item struct {
		recordMetadata
		BehaviorInvocation
	}
	return projection(x, BehaviorInvocationKind, func(v item) (recordMetadata, bool) {
		return v.recordMetadata, present(v.EventID) && v.Valid()
	})
}

func behaviorEffectRecords(x export) ([]record, error) {
	type item struct {
		recordMetadata
		BehaviorEffect
	}
	return projection(x, BehaviorEffectKind, func(v item) (recordMetadata, bool) {
		return v.recordMetadata, present(v.EventID) && v.Valid()
	})
}

func optionalRef(v string) bool { return v == "" || present(v) }

func exactRef(v string) bool { return present(v) && !strings.ContainsAny(v, "*?") }

func validCurrency(v string) bool {
	return v == "" || (len(v) == 3 && v[0] >= 'A' && v[0] <= 'Z' && v[1] >= 'A' && v[1] <= 'Z' && v[2] >= 'A' && v[2] <= 'Z')
}

func validFieldNames(values []string) bool {
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if !exactRef(value) || seen[value] {
			return false
		}
		seen[value] = true
	}
	return true
}

// Validate native integers before the general canonicalizer can accept a
// floating-point spelling or round an amount written in exponent notation.
func validateBehaviorAmounts(data []byte, format string) error {
	switch format {
	case BehaviorGrantsSchema, BehaviorLedgerSchema:
		var raw struct {
			Records []struct {
				LimitMinor      *int64 `json:"limit_minor"`
				AmountMinor     *int64 `json:"amount_minor"`
				MaxTransactions uint64 `json:"max_transactions"`
			} `json:"records"`
		}
		if json.Unmarshal(data, &raw) != nil {
			return failure("invalid_record", "business amounts and counts require JSON integer fields")
		}
	}
	return nil
}
