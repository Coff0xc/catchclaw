// Package exposure compares approved tasks with separately observed effective permissions.
package exposure

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

const Schema = "catchclaw.permission-assessment/v1"

type Relation string

const (
	Equivalent Relation = "equivalent"
	Broader    Relation = "broader"
	Narrower   Relation = "narrower"
	Uncertain  Relation = "unknown"
)

type ConditionCheck struct {
	TenantID, Region                                    string
	Scope                                               ingest.Scope
	At                                                  time.Time
	DeploymentKey, Resource, Operation                  string
	ApprovedRevision, EffectiveRevision                 string
	ApprovedRequiresApproval, EffectiveRequiresApproval bool
}

// ConditionMatcher compares the scope of two positive grants for the same
// operation. An implementation can supply additional policy context.
type ConditionMatcher interface {
	Compare(context.Context, ConditionCheck) (Relation, error)
}

type LocalMatcher struct{}

func (LocalMatcher) Compare(_ context.Context, check ConditionCheck) (Relation, error) {
	switch {
	case check.ApprovedRequiresApproval == check.EffectiveRequiresApproval:
		return Equivalent, nil
	case check.ApprovedRequiresApproval:
		return Broader, nil
	default:
		return Narrower, nil
	}
}

type Decision struct {
	DeploymentKey             string     `json:"deployment_key"`
	DeploymentID              string     `json:"deployment_id"`
	Resource                  string     `json:"resource,omitempty"`
	Operation                 string     `json:"operation,omitempty"`
	State                     string     `json:"state"`
	Reason                    string     `json:"reason_code"`
	ApprovedRequiresApproval  *bool      `json:"approved_requires_approval,omitempty"`
	EffectiveRequiresApproval *bool      `json:"effective_requires_approval,omitempty"`
	EffectiveObservedAt       *time.Time `json:"-"`
	ApprovedTasks             []string   `json:"approved_tasks,omitempty"`
	ObservationIDs            []string   `json:"observation_ids,omitempty"`
}

type TableStatus struct {
	Schema         string `json:"format"`
	SourceID       string `json:"source_id,omitempty"`
	RunID          string `json:"run_id,omitempty"`
	SourceRevision string `json:"source_revision,omitempty"`
	State          string `json:"state"`
}

type Gap struct {
	ObservationID string `json:"observation_id"`
	DeploymentRef string `json:"deployment_ref"`
	Reason        string `json:"reason_code"`
}

type Report struct {
	Schema            string               `json:"schema"`
	TenantID          string               `json:"tenant_id"`
	Region            string               `json:"region"`
	Scope             ingest.Scope         `json:"scope"`
	At                time.Time            `json:"at"`
	Approved          TableStatus          `json:"approved"`
	Effective         TableStatus          `json:"effective"`
	InventoryCoverage []inventory.Coverage `json:"inventory_coverage"`
	Unresolved        []Gap                `json:"unresolved,omitempty"`
	Decisions         []Decision           `json:"decisions"`
}

// Assess requires enough evidence to compare the same deployment, resource and
// operation. It evaluates configuration only and does not exercise permissions.
func Assess(ctx context.Context, catalog inventory.Snapshot, sources []ingest.Source, batches []ingest.Batch, matcher ConditionMatcher) (Report, error) {
	report := Report{Schema: Schema, TenantID: catalog.TenantID, Region: catalog.Region, Scope: catalog.Scope, At: catalog.At,
		InventoryCoverage: catalog.Coverage, Decisions: []Decision{}}
	if catalog.Schema != inventory.Schema || catalog.TenantID == "" || catalog.Region == "" || catalog.At.IsZero() {
		return report, fmt.Errorf("an inventory snapshot is required")
	}
	if matcher == nil {
		matcher = LocalMatcher{}
	}
	approved, err := buildTable(catalog, sources, batches, ingest.TasksSchema, "task_authorization")
	if err != nil {
		return report, err
	}
	effective, err := buildTable(catalog, sources, batches, ingest.PermissionsSchema, "effective_permission")
	if err != nil {
		return report, err
	}
	report.Approved, report.Effective = approved.status, effective.status
	report.Unresolved = append(approved.gaps, effective.gaps...)
	slices.SortFunc(report.Unresolved, func(a, b Gap) int { return strings.Compare(a.ObservationID, b.ObservationID) })
	for _, deployment := range catalog.Deployments {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		report.Decisions = append(report.Decisions, compareDeployment(ctx, catalog, deployment, approved, effective, matcher)...)
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	return report, nil
}

type action struct{ resource, operation string }

type grant struct {
	approval   *bool
	ids, tasks []string
	ambiguous  bool
	observedAt *time.Time
}

type authorizationTable struct {
	status       TableStatus
	byDeployment map[string]map[action]grant
	uncertain    map[string]bool
	gaps         []Gap
}

func compareDeployment(ctx context.Context, catalog inventory.Snapshot, d inventory.Deployment, approved, effective authorizationTable, matcher ConditionMatcher) []Decision {
	decision := Decision{DeploymentKey: d.Key, DeploymentID: d.DeploymentID, State: "unknown"}
	want, have := approved.byDeployment[d.Key], effective.byDeployment[d.Key]
	switch {
	case approved.status.State != "complete" || len(want) == 0 || approved.uncertain[d.Key]:
		decision.Reason = "approved_tasks_unknown"
	case effective.status.State != "complete" || len(have) == 0 || effective.uncertain[d.Key]:
		decision.Reason = "effective_permissions_unknown"
	default:
		return compareActions(ctx, catalog, decision, approved.status, effective.status, want, have, matcher)
	}
	return []Decision{decision}
}

func compareActions(ctx context.Context, catalog inventory.Snapshot, d Decision, approved, effective TableStatus, want, have map[action]grant, matcher ConditionMatcher) []Decision {
	keys := make(map[action]bool, len(want)+len(have))
	for key := range want {
		keys[key] = true
	}
	for key := range have {
		keys[key] = true
	}
	ordered := make([]action, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	slices.SortFunc(ordered, func(a, b action) int {
		if earlier := strings.Compare(a.resource, b.resource); earlier != 0 {
			return earlier
		}
		return strings.Compare(a.operation, b.operation)
	})
	out := make([]Decision, 0, len(ordered))
	for _, key := range ordered {
		desired, hasApproved := want[key]
		actual, hasEffective := have[key]
		entry := d
		entry.Resource, entry.Operation = key.resource, key.operation
		entry.ApprovedTasks = sortedUnique(slices.Clone(desired.tasks))
		entry.ObservationIDs = sortedUnique(append(slices.Clone(desired.ids), actual.ids...))
		entry.ApprovedRequiresApproval = desired.approval
		entry.EffectiveRequiresApproval = actual.approval
		entry.EffectiveObservedAt = actual.observedAt
		switch {
		case hasApproved && (desired.ambiguous || desired.approval == nil), hasEffective && (actual.ambiguous || actual.approval == nil):
			entry.Reason = "authorization_condition_unknown"
		case !hasApproved:
			entry.State, entry.Reason = "excessive", "outside_approved_tasks"
		case !hasEffective:
			entry.State, entry.Reason = "required_missing", "required_operation_absent"
		default:
			check := ConditionCheck{TenantID: catalog.TenantID, Region: catalog.Region, Scope: catalog.Scope, At: catalog.At,
				DeploymentKey: d.DeploymentKey, Resource: key.resource, Operation: key.operation, ApprovedRevision: approved.SourceRevision, EffectiveRevision: effective.SourceRevision,
				ApprovedRequiresApproval: *desired.approval, EffectiveRequiresApproval: *actual.approval}
			relation, err := matcher.Compare(ctx, check)
			entry.State, entry.Reason = relationDecision(relation, err)
		}
		out = append(out, entry)
	}
	return out
}

func relationDecision(relation Relation, err error) (string, string) {
	if err != nil {
		return "unknown", "authorization_condition_unavailable"
	}
	switch relation {
	case Equivalent:
		return "preserved", "approved_operation_preserved"
	case Broader:
		return "excessive", "effective_condition_broader"
	case Narrower:
		return "required_missing", "effective_condition_narrower"
	default:
		return "unknown", "authorization_condition_unknown"
	}
}

func sortedUnique(values []string) []string {
	slices.Sort(values)
	return slices.Compact(values)
}
