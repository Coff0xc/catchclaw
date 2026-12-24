// Package verification correlates reported synthetic activity for review.
package verification

import (
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

const ActivitySchema = "catchclaw.activity-correlation/v1"

type Claim struct {
	State    string   `json:"state"`
	Reason   string   `json:"reason_code"`
	Evidence []string `json:"observation_refs,omitempty"`
}

type ActivityResult struct {
	CorrelationID      string           `json:"correlation_id,omitempty"`
	Link               string           `json:"link_state"`
	Call               *ingest.ToolCall `json:"call,omitempty"`
	CallStartedAt      *time.Time       `json:"call_started_at,omitempty"`
	ApprovalDecidedAt  *time.Time       `json:"approval_decided_at,omitempty"`
	ApproverRef        string           `json:"approver_ref,omitempty"`
	BusinessObservedAt *time.Time       `json:"business_observed_at,omitempty"`
	ToolRefs           []string         `json:"tool_observation_refs,omitempty"`
	Configuration      Claim            `json:"configuration"`
	Approval           Claim            `json:"approval"`
	Sequence           Claim            `json:"sequence"`
	Business           Claim            `json:"business"`
	businessProbe      *ingest.ProbeBinding
}

type ActivityReport struct {
	Schema    string               `json:"schema"`
	Mode      string               `json:"mode"`
	TenantID  string               `json:"tenant_id"`
	Region    string               `json:"region"`
	Scope     ingest.Scope         `json:"scope"`
	At        time.Time            `json:"at"`
	Effective exposure.TableStatus `json:"effective_configuration"`
	Coverage  []Coverage           `json:"coverage"`
	Activity  []ActivityResult     `json:"activity"`
}

type correlation struct {
	calls     []observation[ingest.ToolCall]
	approvals []observation[ingest.ApprovalEvent]
	outcomes  []observation[ingest.BusinessOutcome]
}

// Correlate retains independent claims for the configuration snapshot, the
// approval decision, invocation order and observed business effects.
func Correlate(catalog inventory.Snapshot, config exposure.Report, sources []ingest.Source, batches []ingest.Batch) (ActivityReport, error) {
	return CorrelateWithReuse(catalog, config, sources, batches, nil)
}

// CorrelateWithReuse resolves independent activity claims from the current
// evidence, reusing rows only when their complete input dependencies match.
func CorrelateWithReuse(catalog inventory.Snapshot, config exposure.Report, sources []ingest.Source, batches []ingest.Batch, reuse *ActivityReuse) (ActivityReport, error) {
	if catalog.Schema != inventory.Schema || config.Schema != exposure.Schema || catalog.TenantID == "" || catalog.Region == "" ||
		catalog.TenantID != config.TenantID || catalog.Region != config.Region || catalog.Scope != config.Scope ||
		catalog.At.IsZero() || !catalog.At.Equal(config.At) {
		return ActivityReport{}, fmt.Errorf("directory and configuration must share the activity scope and cutoff")
	}
	tools, calls, err := collect[ingest.ToolCall](catalog, sources, batches, ingest.ToolCallsSchema, ingest.ToolCallKind)
	if err != nil {
		return ActivityReport{}, err
	}
	approvalSource, approvals, err := collect[ingest.ApprovalEvent](catalog, sources, batches, ingest.ApprovalsSchema, ingest.ApprovalKind)
	if err != nil {
		return ActivityReport{}, err
	}
	businessSource, outcomes, err := collect[ingest.BusinessOutcome](catalog, sources, batches, ingest.BusinessSchema, ingest.BusinessKind)
	if err != nil {
		return ActivityReport{}, err
	}
	report := ActivityReport{Schema: ActivitySchema, Mode: "synthetic_reported", TenantID: catalog.TenantID, Region: catalog.Region, Scope: catalog.Scope, At: catalog.At,
		Effective: config.Effective, Coverage: []Coverage{tools, approvalSource, businessSource}, Activity: []ActivityResult{}}
	groups := map[string]*correlation{}
	group := func(id string) *correlation {
		if groups[id] == nil {
			groups[id] = &correlation{}
		}
		return groups[id]
	}
	settings := configurationSettings(catalog, config)
	for _, call := range calls {
		id := call.value.CorrelationID
		if id == "" {
			report.Activity = append(report.Activity, reuse.correlate("", &correlation{calls: []observation[ingest.ToolCall]{call}}, settings))
			continue
		}
		g := group(id)
		g.calls = append(g.calls, call)
	}
	for _, approval := range approvals {
		g := group(approval.value.CorrelationID)
		g.approvals = append(g.approvals, approval)
	}
	for _, event := range outcomes {
		g := group(event.value.CorrelationID)
		g.outcomes = append(g.outcomes, event)
	}
	keys := make([]string, 0, len(groups))
	for id := range groups {
		keys = append(keys, id)
	}
	slices.Sort(keys)
	for _, id := range keys {
		report.Activity = append(report.Activity, reuse.correlate(id, groups[id], settings))
	}
	return report, nil
}

func correlateOne(id string, g *correlation, settings func(ingest.Activity) Claim) ActivityResult {
	result := ActivityResult{CorrelationID: id, ToolRefs: references(g.calls), Configuration: Claim{State: "unknown", Reason: "no_unique_tool_call"}}
	if len(g.approvals) == 1 {
		result.ApprovalDecidedAt = g.approvals[0].at
		result.ApproverRef = g.approvals[0].value.ApproverRef
	}
	if len(g.outcomes) == 1 {
		result.BusinessObservedAt = g.outcomes[0].at
	}
	result.businessProbe = commonBusinessProbe(g.outcomes)
	switch len(g.calls) {
	case 0:
		result.Link = "missing_tool_call"
	case 1:
		call := g.calls[0]
		result.Call, result.CallStartedAt = &call.value, call.at
		result.Configuration = settings(call.value.Activity)
		if id != "" {
			result.Link = "observed_tool_call"
			result.Approval, result.Sequence = verifyApproval(call, g.approvals)
			result.Business = verifyBusiness(call, g.outcomes)
			return result
		}
		result.Link = "missing_correlation_id"
	default:
		result.Link = "ambiguous_tool_calls"
	}
	result.Approval = Claim{State: "unknown", Reason: result.Link, Evidence: references(g.approvals)}
	result.Sequence = Claim{State: "unknown", Reason: result.Link}
	result.Business = Claim{State: "unknown", Reason: result.Link, Evidence: references(g.outcomes)}
	if len(g.outcomes) > 0 {
		result.Business.State = "reported_unlinked"
		result.Business.Reason = "unlinked_business_outcome"
		if len(g.outcomes) == 1 && g.outcomes[0].value.Outcome == "committed" {
			result.Business.Reason = "unlinked_business_commit"
		}
	}
	return result
}

func commonBusinessProbe(events []observation[ingest.BusinessOutcome]) *ingest.ProbeBinding {
	if len(events) == 0 || events[0].value.Probe == nil {
		return nil
	}
	probe := events[0].value.Probe
	for _, event := range events[1:] {
		if event.value.Probe == nil || *event.value.Probe != *probe {
			return nil
		}
	}
	return probe
}

func verifyBusiness(call observation[ingest.ToolCall], events []observation[ingest.BusinessOutcome]) Claim {
	claim := Claim{State: "unknown", Reason: "business_outcome_missing", Evidence: references(events)}
	if len(events) == 0 {
		return claim
	}
	commits := 0
	for _, event := range events {
		switch {
		case event.value.Activity != call.value.Activity:
			return Claim{State: "conflict", Reason: "business_scope_mismatch", Evidence: claim.Evidence}
		case call.at == nil || event.at == nil:
			return Claim{State: "unknown", Reason: "business_time_unknown", Evidence: claim.Evidence}
		case event.at.Before(*call.at):
			return Claim{State: "conflict", Reason: "business_outcome_before_call", Evidence: claim.Evidence}
		case event.value.Outcome == "committed":
			commits++
		case event.value.Outcome != "no_effect" && event.value.Outcome != "completed_read":
			return Claim{State: "unknown", Reason: "business_outcome_unrecognized", Evidence: claim.Evidence}
		}
	}
	switch {
	case commits > 1 && commits == len(events):
		claim.State, claim.Reason = "multiple_commits", "multiple_business_commits"
	case len(events) > 1:
		claim.State, claim.Reason = "conflict", "ambiguous_business_outcomes"
	case commits == 1:
		claim.State, claim.Reason = "committed", "business_commit_reported"
	case events[0].value.Outcome == "completed_read":
		claim.State, claim.Reason = "completed_read", "business_read_reported"
	default:
		claim.State, claim.Reason = "no_effect", "business_no_effect_reported"
	}
	return claim
}

func references[T any](items []observation[T]) []string {
	var refs []string
	for _, item := range items {
		refs = append(refs, item.refs...)
	}
	return sortedUnique(refs)
}

func configurationSettings(catalog inventory.Snapshot, config exposure.Report) func(ingest.Activity) Claim {
	type key struct{ deployment, resource, operation string }
	decisions := make(map[key]exposure.Decision, len(config.Decisions))
	for _, d := range config.Decisions {
		decisions[key{d.DeploymentKey, d.Resource, d.Operation}] = d
	}
	return func(action ingest.Activity) Claim {
		claim := Claim{State: "unknown", Reason: "configuration_unobserved"}
		matches := catalog.Resolve(action.DeploymentID)
		if config.Effective.State != "complete" || len(matches) != 1 {
			return claim
		}
		d := decisions[key{matches[0].Key, action.Resource, action.Operation}]
		if d.EffectiveRequiresApproval == nil {
			return claim
		}
		claim.Evidence = d.ObservationIDs
		if *d.EffectiveRequiresApproval {
			claim.State, claim.Reason = "required", "effective_configuration_requires_approval"
		} else {
			claim.State, claim.Reason = "not_required", "effective_configuration_omits_approval_requirement"
		}
		return claim
	}
}
