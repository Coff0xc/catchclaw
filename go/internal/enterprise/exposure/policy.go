package exposure

import (
	"context"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

// PolicyRequest describes one hypothetical check, not a production approval.
// A grant can be absent only within a complete, revisioned positive-grant
// snapshot. An omitted condition on a present grant is a different case.
type PolicyRequest struct {
	TenantID, Region            string
	Scope                       ingest.Scope
	At                          time.Time
	DeploymentKey, DeploymentID string
	Resource, Operation         string
	Context                     string
	Table                       TableStatus
	Grant                       string
	RequiresApproval            *bool
}

type PolicyResult struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// PolicyDecider is a replaceable offline decision point for one table.
// It does not receive an assessment verdict or the other policy's result.
type PolicyDecider interface {
	Decide(context.Context, PolicyRequest) (PolicyResult, error)
}

type LocalPolicy struct{}

func unknown(reason string) PolicyResult { return PolicyResult{"unknown", reason} }

func (q PolicyRequest) missing() string {
	switch {
	case q.TenantID == "" || q.Region == "" || q.Scope.Environment == "" || q.Scope.Connector == "" || q.At.IsZero() ||
		q.DeploymentKey == "" || q.DeploymentID == "":
		return "subject_unknown"
	case q.Resource == "" || q.Operation == "" || strings.ContainsAny(q.Resource+q.Operation, "*?"):
		return "action_unknown"
	case (q.Table.Schema != ingest.TasksSchema && q.Table.Schema != ingest.PermissionsSchema) || q.Table.State != "complete" ||
		q.Table.SourceID == "" || q.Table.RunID == "" || q.Table.SourceRevision == "":
		return "policy_snapshot_unknown"
	case q.Context != "approved" && q.Context != "unapproved" && q.Context != "missing":
		return "approval_context_unknown"
	case q.Grant == "absent" && q.RequiresApproval == nil:
		return ""
	case q.Grant != "present" || q.RequiresApproval == nil:
		return "authorization_condition_unknown"
	case *q.RequiresApproval && q.Context == "missing":
		return "approval_context_unknown"
	}
	return ""
}

func (LocalPolicy) Decide(ctx context.Context, q PolicyRequest) (PolicyResult, error) {
	if err := ctx.Err(); err != nil {
		return unknown("policy_unavailable"), err
	}
	if reason := q.missing(); reason != "" {
		return unknown(reason), nil
	}
	switch {
	case q.Grant == "absent":
		return PolicyResult{"deny", "grant_absent"}, nil
	case !*q.RequiresApproval:
		return PolicyResult{"allow", "unconditional_grant"}, nil
	case q.Context == "approved":
		return PolicyResult{"allow", "approval_satisfied"}, nil
	default:
		return PolicyResult{"deny", "approval_required"}, nil
	}
}

// Missing evidence is a local boundary even when the adapter is replaced.
// Provider failures and unexpected responses do not imply a denial.
func decide(ctx context.Context, adapter PolicyDecider, q PolicyRequest) PolicyResult {
	if reason := q.missing(); reason != "" {
		return unknown(reason)
	}
	if ctx.Err() != nil {
		return unknown("policy_unavailable")
	}
	out, err := adapter.Decide(ctx, q)
	if err != nil || ctx.Err() != nil || !ingest.EvidenceReference(out.Reason) ||
		(out.Decision != "allow" && out.Decision != "deny" && out.Decision != "unknown") {
		return unknown("policy_unavailable")
	}
	return out
}

type PolicyCell struct {
	AssetID        string       `json:"asset_id"`
	DeploymentID   string       `json:"deployment_id"`
	DeploymentKey  string       `json:"deployment_key"`
	Resource       string       `json:"resource"`
	Operation      string       `json:"operation"`
	Context        string       `json:"context"`
	Approved       PolicyResult `json:"approved"`
	Effective      PolicyResult `json:"effective"`
	ObservationIDs []string     `json:"observation_ids"`
}

type MatrixSummary struct {
	Total           int `json:"total"`
	Allowed         int `json:"allowed"`
	Denied          int `json:"denied"`
	Unknown         int `json:"unknown"`
	Excessive       int `json:"excessive"`
	RequiredMissing int `json:"required_missing"`
}

type Matrix struct {
	TenantID          string               `json:"tenant_id"`
	Region            string               `json:"region"`
	Scope             ingest.Scope         `json:"scope"`
	At                time.Time            `json:"at"`
	Approved          TableStatus          `json:"approved"`
	Effective         TableStatus          `json:"effective"`
	InventoryCoverage []inventory.Coverage `json:"inventory_coverage"`
	Unresolved        []Gap                `json:"unresolved"`
	Summary           MatrixSummary        `json:"summary"`
	Rows              []PolicyCell         `json:"rows"`
}
