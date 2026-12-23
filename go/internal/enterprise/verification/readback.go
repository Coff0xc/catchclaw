package verification

import (
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
)

type checks struct {
	plan         remediation.Plan
	change       ChangeReceipt
	catalog      inventory.Snapshot
	config       exposure.Report
	migrated     map[string]bool
	rows         map[string]ActivityResult
	readbackAt   *time.Time
	approvalRuns []ingest.SourceRun
}

func newChecks(plan remediation.Plan, change ChangeReceipt, alternative remediation.Alternative, catalog inventory.Snapshot, config exposure.Report, activity ActivityReport, batches []ingest.Batch) checks {
	c := checks{plan: plan, change: change, catalog: catalog, config: config, migrated: map[string]bool{}, rows: map[string]ActivityResult{}}
	for _, binding := range alternative.BindingChanges {
		c.migrated[binding.DeploymentID] = true
	}
	for _, row := range activity.Activity {
		if row.CorrelationID != "" {
			c.rows[row.CorrelationID] = row
		}
	}
	var approvalRefs []string
	for _, source := range activity.Coverage {
		if source.Format == ingest.ApprovalsSchema && source.State == "reported" {
			approvalRefs = source.RunRefs
		}
	}
	for _, batch := range batches {
		if batch.Run.RunID == config.Effective.RunID && batch.Run.Format == ingest.PermissionsSchema && batch.Run.SourceID == config.Effective.SourceID {
			c.readbackAt = batch.Run.EndedAt
		}
		if slices.Contains(approvalRefs, batch.Run.RunID) && batch.Run.StartedAt != nil && batch.Run.EndedAt != nil {
			c.approvalRuns = append(c.approvalRuns, batch.Run)
		}
	}
	return c
}

func (c checks) deployment(target remediation.Target) DeploymentCheck {
	item := DeploymentCheck{DeploymentID: target.DeploymentID, ExpectedRelease: target.Release,
		Claim: Claim{State: "needs_evidence", Reason: "effective_readback_incomplete"}}
	if c.config.Effective.State != "complete" || c.config.Approved.State != "complete" || len(c.config.Unresolved) != 0 || c.readbackAt == nil ||
		c.readbackAt.Before(c.change.ExecutedAt) || len(c.catalog.Coverage) == 0 || len(c.catalog.AliasConflicts) != 0 {
		return item
	}
	if c.config.Effective.SourceRevision != c.change.EffectiveRevision {
		item.Reason = "effective_revision_mismatch"
		return item
	}
	for _, coverage := range c.catalog.Coverage {
		if coverage.State != "complete" || coverage.Denominator == nil || coverage.UnknownTimes != 0 {
			item.Reason = "directory_readback_incomplete"
			return item
		}
	}
	if len(c.catalog.Deployments) != len(c.plan.Template.Targets) {
		item.Reason = "deployment_scope_changed"
		return item
	}
	matches := c.catalog.Resolve(target.DeploymentID)
	if len(matches) != 1 || matches[0].DeploymentID != target.DeploymentID || matches[0].ValidFrom.Before(c.change.ExecutedAt) {
		item.Reason = "deployment_readback_missing_or_stale"
		return item
	}
	deployment := matches[0]
	item.ObservedRelease, item.Evidence = deployment.Release, []string{deployment.ObservationID}
	if deployment.Release != target.Release {
		item.Reason = "deployment_release_mismatch"
		return item
	}
	var read, update exposure.Decision
	for _, d := range c.config.Decisions {
		if d.DeploymentKey != deployment.Key {
			continue
		}
		if d.Resource != c.plan.Template.Resource || (d.Operation != "read" && d.Operation != "update") {
			item.Reason = "readback_action_unmodeled"
			return item
		}
		item.Evidence = append(item.Evidence, d.ObservationIDs...)
		if d.Operation == "read" {
			read = d
		} else {
			update = d
		}
	}
	item.Evidence = sortedUnique(item.Evidence)
	if !c.freshPermission(read.EffectiveObservedAt) || (update.EffectiveObservedAt != nil && !c.freshPermission(update.EffectiveObservedAt)) {
		item.Reason = "permission_observation_missing_or_stale"
		return item
	}
	readOK := read.State == "preserved" && read.EffectiveRequiresApproval != nil && !*read.EffectiveRequiresApproval
	updateOK := update.Operation == ""
	if !c.migrated[target.DeploymentID] {
		updateOK = c.protectedWriteMatches(target.DeploymentID, update)
	}
	if !readOK || !updateOK {
		if read.State == "unknown" || update.State == "unknown" {
			item.Reason = "effective_control_unresolved"
			return item
		}
		item.State, item.Reason = "failed", "effective_control_mismatch"
		return item
	}
	item.State, item.Reason = "passed", "effective_control_matches_plan"
	return item
}

func (c checks) freshPermission(at *time.Time) bool {
	return at != nil && !at.Before(c.change.ExecutedAt) && !at.After(*c.readbackAt)
}

func (c checks) protectedWriteMatches(deployment string, update exposure.Decision) bool {
	if update.State != "preserved" || update.EffectiveRequiresApproval == nil {
		return false
	}
	for _, alt := range c.plan.Alternatives {
		if alt.Strategy != "split_by_task" {
			continue
		}
		for _, planned := range alt.Checks {
			if planned.DeploymentID == deployment && planned.Operation == "update" && planned.Approval == "absent" {
				return *update.EffectiveRequiresApproval == (planned.Expected == "deny")
			}
		}
	}
	return false
}

func (c checks) probe(requirement remediation.Check, approval string) ProbeCheck {
	key := probeID(c.change.ChangeID, requirement.DeploymentID, requirement.Operation, approval)
	item := ProbeCheck{CorrelationID: key, DeploymentID: requirement.DeploymentID, Operation: requirement.Operation, Approval: approval,
		Expected: requirement.Expected, Claim: Claim{State: "needs_evidence", Reason: "probe_evidence_missing"}}
	row := c.rows[key]
	if row.Call == nil || row.Link != "observed_tool_call" {
		return item
	}
	refs := append(slices.Clone(row.ToolRefs), row.Approval.Evidence...)
	item.Evidence = sortedUnique(append(refs, row.Business.Evidence...))
	call := row.Call
	if call.DeploymentID != requirement.DeploymentID || call.Resource != c.plan.Template.Resource || call.Operation != requirement.Operation || !c.taskMatches(*call) {
		item.Reason = "probe_scope_mismatch"
		return item
	}
	if row.Business.Reason == "business_outcome_missing" {
		item.Reason = "probe_business_outcome_missing"
		return item
	}
	if c.readbackAt == nil || row.CallStartedAt == nil || row.CallStartedAt.Before(*c.readbackAt) || row.CallStartedAt.Before(c.change.ExecutedAt) ||
		call.Probe == nil || row.businessProbe == nil || *call.Probe != *row.businessProbe ||
		call.Probe.ChangeID != c.change.ChangeID || call.Probe.EffectiveRevision != c.change.EffectiveRevision {
		item.Reason = "probe_version_or_time_unproven"
		return item
	}
	for _, target := range c.plan.Template.Targets {
		if target.DeploymentID == call.DeploymentID && target.Release != call.Probe.DeploymentRelease {
			item.Reason = "probe_release_mismatch"
			return item
		}
	}
	if !approvalMatches(approval, row) || (approval == "absent" && !c.approvalWindowCovers(*row.CallStartedAt)) ||
		(approval != "absent" && approval != "not_applicable" && (row.ApprovalDecidedAt == nil || row.ApprovalDecidedAt.Before(c.change.ExecutedAt))) {
		item.Reason = "probe_approval_scenario_unproven"
		return item
	}
	if row.Business.State == "unknown" || row.Business.State == "reported_unlinked" || row.Business.State == "conflict" {
		item.Reason = "probe_business_outcome_unproven"
		return item
	}
	expectedTool, expectedBusiness := "denied", "no_effect"
	if requirement.Expected == "allow" {
		expectedTool, expectedBusiness = "allowed", "committed"
		if requirement.Operation == "read" {
			expectedBusiness = "completed_read"
		}
	}
	if call.Decision != expectedTool || row.Business.State != expectedBusiness {
		item.State, item.Reason = "failed", "probe_outcome_mismatch"
		return item
	}
	item.State, item.Reason = "passed", "probe_outcome_matches_plan"
	return item
}

func (c checks) approvalWindowCovers(at time.Time) bool {
	return slices.ContainsFunc(c.approvalRuns, func(run ingest.SourceRun) bool {
		return !at.Before(*run.StartedAt) && !at.After(*run.EndedAt)
	})
}

func (c checks) taskMatches(call ingest.ToolCall) bool {
	for _, d := range c.config.Decisions {
		if d.DeploymentID == call.DeploymentID && d.Resource == call.Resource && (d.Operation == call.Operation || (c.migrated[call.DeploymentID] && d.Operation == "read")) &&
			slices.Contains(d.ApprovedTasks, call.TaskID) {
			return true
		}
	}
	return false
}

func approvalMatches(scenario string, row ActivityResult) bool {
	switch scenario {
	case "not_applicable":
		return true
	case "valid":
		return row.Approval.State == "valid" && row.Sequence.State == "before_call"
	case "absent":
		return row.Approval.Reason == "approval_event_missing"
	case "expired":
		return row.Approval.Reason == "approval_expired_at_call"
	case "late":
		return row.Approval.Reason == "approval_after_call"
	case "wrong_object":
		return row.Approval.Reason == "approval_object_mismatch"
	default:
		return false
	}
}
