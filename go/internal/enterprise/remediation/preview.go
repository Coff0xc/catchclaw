package remediation

import (
	"cmp"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const Schema = "catchclaw.change-plan/v1"

type Plan struct {
	Schema       string               `json:"schema"`
	ID           string               `json:"plan_id,omitempty"`
	Mode         string               `json:"mode"`
	Scope        risk.Scope           `json:"scope"`
	CaseID       string               `json:"case_id"`
	CaseRevision uint64               `json:"case_revision"`
	At           time.Time            `json:"at"`
	Template     Template             `json:"template"`
	Approved     exposure.TableStatus `json:"approved"`
	Effective    exposure.TableStatus `json:"effective"`
	Alternatives []Alternative        `json:"alternatives"`
}

type Alternative struct {
	Strategy          string          `json:"strategy"`
	Status            string          `json:"status"`
	RemoveSharedWrite bool            `json:"remove_shared_write"`
	BindingChanges    []BindingChange `json:"binding_changes"`
	Checks            []Check         `json:"checks"`
}

type BindingChange struct {
	DeploymentKey string `json:"deployment_key"`
	DeploymentID  string `json:"deployment_id"`
	From          string `json:"from"`
	To            string `json:"to"`
}

type Check struct {
	DeploymentID string `json:"deployment_id"`
	Operation    string `json:"operation"`
	Approval     string `json:"approval"`
	Expected     string `json:"expected"`
	Before       string `json:"before"`
	Projected    string `json:"projected"`
}

type permissions struct{ read, write exposure.Decision }

// Preview binds modeled outcomes to the currently observed case and revisions.
// It performs no writes and supplies no approval or verification evidence.
func Preview(template Template, c risk.Case, catalog inventory.Snapshot, report exposure.Report, owner string) (Plan, error) {
	if err := template.validate(); err != nil {
		return Plan{}, err
	}
	if err := checkPreconditions(template, c, catalog, report, owner); err != nil {
		return Plan{}, err
	}
	operations, err := modelOperations(template, catalog, report)
	if err != nil {
		return Plan{}, err
	}
	template.Targets = slices.Clone(template.Targets)
	slices.SortFunc(template.Targets, func(a, b Target) int { return cmp.Compare(a.DeploymentID, b.DeploymentID) })
	template.ReviewExpiresAt = template.ReviewExpiresAt.UTC()
	plan := Plan{
		Schema: Schema, Mode: "synthetic_simulation", Scope: c.Scope, CaseID: c.ID, CaseRevision: c.Revision, At: report.At,
		Template: template, Approved: report.Approved, Effective: report.Effective,
		Alternatives: []Alternative{project(template, operations, true), project(template, operations, false)},
	}
	plan.ID, err = evidence.HashValue(plan)
	return plan, err
}

func checkPreconditions(t Template, c risk.Case, catalog inventory.Snapshot, report exposure.Report, owner string) error {
	if c.Scope != t.Scope || c.Schema != risk.CaseSchema || (c.State != "open" && c.State != "pending_verification") || c.Revision == 0 || c.Cause != "outside_approved_tasks" {
		return fmt.Errorf("template requires an open out-of-task permission case in the same scope")
	}
	action, err := risk.ActionRef(c.Scope, t.Resource, "update")
	if err != nil {
		return err
	}
	if c.ActionRef != action {
		return fmt.Errorf("binding template targets a different action than the case")
	}
	if report.At.Before(c.OpenedAt) || !report.At.Before(t.ReviewExpiresAt) {
		return fmt.Errorf("replan: cutoff is outside the case and template review interval")
	}
	if report.Approved.State != "complete" || report.Effective.State != "complete" || len(report.Unresolved) != 0 ||
		len(catalog.Coverage) == 0 || len(catalog.AliasConflicts) != 0 {
		return fmt.Errorf("binding preview requires complete, unambiguous directory and authorization evidence")
	}
	for _, coverage := range catalog.Coverage {
		if coverage.State != "complete" || coverage.Denominator == nil || coverage.UnknownTimes != 0 {
			return fmt.Errorf("binding preview requires complete directory coverage")
		}
	}
	if report.Effective.SourceRevision != t.ExpectedEffectiveRevision {
		return fmt.Errorf("replan: effective permission revision changed")
	}
	current, err := risk.Reconcile(c.Scope, catalog, report, owner, []risk.Case{c})
	if err != nil {
		return err
	}
	if len(current) != 1 || !reflect.DeepEqual(current[0], c) {
		return fmt.Errorf("replan: record a fresh assessment of the changed case evidence")
	}
	return nil
}

func modelOperations(t Template, catalog inventory.Snapshot, report exposure.Report) (map[string]permissions, error) {
	if len(t.Targets) != len(catalog.Deployments) {
		return nil, fmt.Errorf("replan: binding targets do not cover the current deployment set")
	}
	operations := make(map[string]permissions, len(t.Targets))
	for _, target := range t.Targets {
		matches := catalog.Resolve(target.DeploymentID)
		if len(matches) != 1 || matches[0].DeploymentID != target.DeploymentID || matches[0].Release != target.Release {
			return nil, fmt.Errorf("replan: binding target %q has a different identity or release", target.DeploymentID)
		}
		operations[target.DeploymentID] = permissions{}
	}
	for _, decision := range report.Decisions {
		pair, covered := operations[decision.DeploymentID]
		if !covered || decision.Resource != t.Resource || decision.EffectiveRequiresApproval == nil {
			return nil, fmt.Errorf("binding preview encountered an unmodeled deployment, resource or grant")
		}
		switch decision.Operation {
		case "read":
			if pair.read.Operation != "" || decision.State != "preserved" || *decision.EffectiveRequiresApproval {
				return nil, fmt.Errorf("read-only binding requires an unconditional approved read on every deployment")
			}
			pair.read = decision
		case "update":
			if pair.write.Operation != "" || (decision.State != "preserved" && decision.Reason != "outside_approved_tasks") {
				return nil, fmt.Errorf("binding preview encountered an unsupported update decision")
			}
			pair.write = decision
		default:
			return nil, fmt.Errorf("binding preview encountered an unmodeled operation")
		}
		operations[decision.DeploymentID] = pair
	}
	for _, pair := range operations {
		if pair.read.Operation == "" || pair.write.Operation == "" {
			return nil, fmt.Errorf("binding preview requires observed read and update grants for every deployment")
		}
	}
	return operations, nil
}

func project(t Template, operations map[string]permissions, global bool) Alternative {
	alt := Alternative{Strategy: "split_by_task", Status: "ready_for_review", RemoveSharedWrite: global,
		BindingChanges: []BindingChange{}, Checks: make([]Check, 0, 3*len(t.Targets))}
	if global {
		alt.Strategy = "tighten_shared_binding"
	}
	for _, target := range t.Targets {
		pair := operations[target.DeploymentID]
		migrate := !global && pair.write.ApprovedRequiresApproval == nil
		if migrate {
			alt.BindingChanges = append(alt.BindingChanges, BindingChange{
				DeploymentKey: pair.write.DeploymentKey, DeploymentID: target.DeploymentID, From: t.SharedBinding, To: t.ReadOnlyBinding,
			})
		}
		checks := []Check{
			simulate(pair.read, "not_applicable", false, false),
			simulate(pair.write, "absent", false, global || migrate),
			simulate(pair.write, "valid", true, global || migrate),
		}
		for _, check := range checks {
			if check.Expected != check.Projected {
				alt.Status = "blocked_by_regression"
			}
		}
		alt.Checks = append(alt.Checks, checks...)
	}
	return alt
}

func simulate(d exposure.Decision, approval string, approved, remove bool) Check {
	before := outcome(d.EffectiveRequiresApproval, approved)
	projected := before
	if remove {
		projected = "deny"
	}
	return Check{DeploymentID: d.DeploymentID, Operation: d.Operation, Approval: approval,
		Expected: outcome(d.ApprovedRequiresApproval, approved), Before: before, Projected: projected}
}

func outcome(required *bool, approved bool) string {
	if required != nil && (!*required || approved) {
		return "allow"
	}
	return "deny"
}
