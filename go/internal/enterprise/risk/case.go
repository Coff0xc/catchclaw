// Package risk projects local permission findings into cases for review.
package risk

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const CaseSchema = "catchclaw.risk-case/v1"

type Scope struct {
	TenantID    string `json:"tenant_id"`
	Region      string `json:"region"`
	Environment string `json:"environment"`
	Connector   string `json:"connector"`
}

func ScopeFor(q inventory.Query) Scope {
	return Scope{q.TenantID, q.Region, q.Scope.Environment, q.Scope.Connector}
}

func (s Scope) Valid() bool {
	return s.TenantID != "" && s.Region != "" && s.Environment != "" && s.Connector != ""
}

func (s Scope) matches(t, r string, v ingest.Scope) bool {
	return s == Scope{t, r, v.Environment, v.Connector}
}

type Item struct {
	DeploymentKey   string   `json:"deployment_key"`
	DeploymentID    string   `json:"deployment_id"`
	OwnerRef        string   `json:"owner_ref,omitempty"`
	State           string   `json:"state"`
	EvidenceGrade   string   `json:"evidence_grade"`
	Impact          string   `json:"impact_code"`
	FindingRef      string   `json:"finding_ref"`
	ObservationRefs []string `json:"observation_refs,omitempty"`
	SourceRunRefs   []string `json:"source_run_refs,omitempty"`
	ReviewReason    string   `json:"review_reason,omitempty"`
}

type Case struct {
	Schema         string                `json:"schema"`
	Scope          Scope                 `json:"scope"`
	ID             string                `json:"case_id"`
	Revision       uint64                `json:"revision"`
	ControlID      string                `json:"control_id"`
	CauseRef       string                `json:"cause_ref"`
	Cause          string                `json:"cause_code"`
	ActionRef      string                `json:"action_ref"`
	OwnerRef       string                `json:"owner_ref,omitempty"`
	State          string                `json:"state"`
	Priority       string                `json:"priority"`
	ReviewPriority string                `json:"review_priority"`
	OpenedAt       time.Time             `json:"opened_at"`
	Affected       []Item                `json:"affected"`
	Protected      []Item                `json:"protected"`
	Round          uint64                `json:"round,omitempty"`
	Verification   *VerificationProgress `json:"verification,omitempty"`
}

type VerificationProgress struct {
	RecordRef  string     `json:"record_ref"`
	PlanRef    string     `json:"plan_ref"`
	Decision   string     `json:"decision"`
	At         time.Time  `json:"at"`
	ReadbackAt *time.Time `json:"readback_at,omitempty"`
}

func (c Case) RoundNumber() uint64 {
	if c.Round == 0 {
		return 1
	}
	return c.Round
}

type decisionKey struct{ deployment, action string }

// Reconcile preserves every open finding until independent verification.
func Reconcile(scope Scope, catalog inventory.Snapshot, report exposure.Report, owner string, previous []Case) ([]Case, error) {
	if !scope.Valid() || catalog.Schema != inventory.Schema || report.Schema != exposure.Schema ||
		!scope.matches(catalog.TenantID, catalog.Region, catalog.Scope) || !scope.matches(report.TenantID, report.Region, report.Scope) ||
		report.At.IsZero() || !report.At.Equal(catalog.At) {
		return nil, fmt.Errorf("assessment and directory must share the same tenant, region, scope and cutoff")
	}
	deployments := make(map[string]inventory.Deployment, len(catalog.Deployments))
	for _, d := range catalog.Deployments {
		deployments[d.Key] = d
	}
	actions := make(map[decisionKey]exposure.Decision, len(report.Decisions))
	protected := map[string][]Item{}
	deploymentGaps := make(map[string]string)
	for _, d := range report.Decisions {
		if d.Resource == "" || d.Operation == "" {
			if d.State == "unknown" {
				deploymentGaps[d.DeploymentKey] = d.Reason
			}
			continue
		}
		ref, err := ActionRef(scope, d.Resource, d.Operation)
		if err != nil {
			return nil, err
		}
		key := decisionKey{d.DeploymentKey, ref}
		if _, duplicate := actions[key]; duplicate {
			return nil, fmt.Errorf("duplicate assessment decision for deployment and operation")
		}
		actions[key] = d
		if d.State == "preserved" && d.ApprovedRequiresApproval != nil && *d.ApprovedRequiresApproval {
			item, err := findingItem(d, deployments[d.DeploymentKey], ref, report, "approved_dependency")
			if err != nil {
				return nil, err
			}
			protected[ref] = append(protected[ref], item)
		}
	}

	cases := make(map[string]Case, len(previous))
	closedAt := map[string]time.Time{}
	for _, old := range previous {
		if old.Scope != scope || old.Schema != CaseSchema || (old.State != "open" && old.State != "pending_verification" && old.State != "verified_closed") {
			return nil, fmt.Errorf("catalog contains a case outside the current scope or lifecycle")
		}
		if old.State == "verified_closed" {
			if old.Verification == nil || old.Verification.ReadbackAt == nil {
				return nil, fmt.Errorf("closed case lacks a verification record reference")
			}
			cases[old.ID] = old
			closedAt[old.ID] = *old.Verification.ReadbackAt
			continue
		}
		old.Affected = slices.Clone(old.Affected)
		old.Protected = slices.Clone(old.Protected)
		old.OwnerRef = owner
		for i, item := range old.Affected {
			if d, exists := deployments[item.DeploymentKey]; exists {
				item.OwnerRef = d.OwnerRef
			}
			d, covered := actions[decisionKey{item.DeploymentKey, old.ActionRef}]
			switch {
			case covered && d.State != "unknown":
				item.State = "needs_verification"
				item.ReviewReason = "previous_finding_not_reconfirmed"
			case covered:
				item.State = "needs_evidence"
				item.ReviewReason = d.Reason
			default:
				item.State = "needs_evidence"
				item.ReviewReason = coverageReason(report, deploymentGaps[item.DeploymentKey])
			}
			old.Affected[i] = item
		}
		for i, item := range old.Protected {
			item.State = "needs_evidence"
			item.ReviewReason = "protected_dependency_requires_review"
			old.Protected[i] = item
		}
		cases[old.ID] = old
	}

	for key, d := range actions {
		control, impact := controlFor(d.State)
		if control == "" {
			continue
		}
		deployment, exists := deployments[d.DeploymentKey]
		if !exists {
			return nil, fmt.Errorf("assessment finding has no registered deployment")
		}
		cause, err := evidence.HashValue(struct{ Action, Reason string }{key.action, d.Reason})
		if err != nil {
			return nil, err
		}
		id, err := evidence.HashValue(struct {
			Scope          Scope
			Control, Cause string
		}{scope, control, cause})
		if err != nil {
			return nil, err
		}
		if closed, found := closedAt[id]; found && (d.EffectiveObservedAt == nil || !d.EffectiveObservedAt.After(closed)) {
			continue
		}
		c, exists := cases[id]
		if !exists {
			c = Case{Schema: CaseSchema, Scope: scope, ID: id, ControlID: control, CauseRef: cause, Cause: d.Reason,
				ActionRef: key.action, OwnerRef: owner, State: "open", Priority: "p2", OpenedAt: report.At.UTC()}
		}
		if c.State == "verified_closed" {
			c.Round = c.RoundNumber() + 1
			c.State, c.Verification, c.OwnerRef = "open", nil, owner
			c.Affected, c.Protected = nil, nil
		}
		item, err := findingItem(d, deployment, key.action, report, impact)
		if err != nil {
			return nil, err
		}
		c.Affected = put(c.Affected, item)
		cases[id] = c
	}

	out := make([]Case, 0, len(cases))
	for _, c := range cases {
		if c.State == "verified_closed" {
			out = append(out, c)
			continue
		}
		c.ReviewPriority = "standard"
		for _, p := range protected[c.ActionRef] {
			c.Protected = put(c.Protected, p)
		}
		for _, item := range c.Affected {
			if item.State == "needs_evidence" {
				c.ReviewPriority = "expedited"
				break
			}
		}
		sortItems(c.Affected)
		sortItems(c.Protected)
		if c.Protected == nil {
			c.Protected = []Item{}
		}
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b Case) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// ActionRef identifies a resource and operation within one risk scope.
func ActionRef(scope Scope, resource, operation string) (string, error) {
	return evidence.HashValue(struct {
		Scope               Scope
		Resource, Operation string
	}{scope, resource, operation})
}

func controlFor(state string) (string, string) {
	switch state {
	case "excessive":
		return "agent.approved_task_scope", "configured_permission_excess"
	case "required_missing":
		return "agent.required_operation", "configured_permission_gap"
	default:
		return "", ""
	}
}

func findingItem(d exposure.Decision, deploy inventory.Deployment, action string, r exposure.Report, impact string) (Item, error) {
	ids := references(d.ObservationIDs)
	runs := references([]string{r.Approved.RunID, r.Effective.RunID})
	ref, err := evidence.HashValue(struct {
		Deployment, Action, State, Reason string
		Observations, Runs                []string
	}{
		d.DeploymentKey, action, d.State, d.Reason, ids, runs,
	})
	if err != nil {
		return Item{}, err
	}
	return Item{DeploymentKey: d.DeploymentKey, DeploymentID: d.DeploymentID, OwnerRef: deploy.OwnerRef, State: "confirmed",
		EvidenceGrade: "reported", Impact: impact, FindingRef: ref, ObservationRefs: ids, SourceRunRefs: runs}, nil
}

func references(ids []string) []string {
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		if evidence.IsHash(id) {
			result = append(result, id)
		}
	}
	slices.Sort(result)
	return slices.Compact(result)
}

func coverageReason(report exposure.Report, gap string) string {
	switch {
	case report.Approved.State != "complete":
		return "approved_tasks_unknown"
	case report.Effective.State != "complete":
		return "effective_permissions_unknown"
	}
	if gap != "" {
		return gap
	}
	return "prior_scope_not_observed"
}

func put(list []Item, item Item) []Item {
	for i, entry := range list {
		if entry.DeploymentKey == item.DeploymentKey {
			list[i] = item
			return list
		}
	}
	return append(list, item)
}

func sortItems(items []Item) {
	slices.SortFunc(items, func(a, b Item) int { return strings.Compare(a.DeploymentKey, b.DeploymentKey) })
}
