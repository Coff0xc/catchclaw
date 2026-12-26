package exposure

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

type policySubject struct {
	key, id, asset string
}

type policyAction struct {
	policySubject
	action
}

type policyEvidence struct {
	keys    map[policyAction]bool
	facts   map[policyAction]Decision
	pending map[policySubject]string
}

// BuildMatrix consumes native inventory and exposure objects at one checkpoint.
// prior contributes only the earlier action keys. In particular, a withdrawn
// permission must remain visible even when both current grant lists omit it.
func BuildMatrix(ctx context.Context, directory inventory.Snapshot, current Report, prior *Matrix, adapter PolicyDecider) (Matrix, error) {
	if directory.Schema != inventory.Schema || current.Schema != Schema || current.TenantID == "" || current.Region == "" ||
		current.Scope.Environment == "" || current.Scope.Connector == "" || current.At.IsZero() ||
		current.TenantID != directory.TenantID || current.Region != directory.Region || current.Scope != directory.Scope || !current.At.Equal(directory.At) {
		return Matrix{}, errors.New("policy matrix requires a matching inventory and exposure checkpoint")
	}
	if prior != nil && (prior.TenantID != current.TenantID || prior.Region != current.Region || prior.Scope != current.Scope ||
		prior.At.IsZero() || prior.At.After(current.At)) {
		return Matrix{}, errors.New("policy matrix cannot carry actions from another scope or a future checkpoint")
	}
	if adapter == nil {
		adapter = LocalPolicy{}
	}
	out := Matrix{
		TenantID: current.TenantID, Region: current.Region, Scope: current.Scope, At: current.At,
		Approved: current.Approved, Effective: current.Effective, InventoryCoverage: directory.Coverage,
		Unresolved: append([]Gap{}, current.Unresolved...), Rows: []PolicyCell{},
	}
	p := collectPolicy(directory, current, prior)
	ordered := make([]policyAction, 0, len(p.keys))
	for key := range p.keys {
		ordered = append(ordered, key)
	}
	slices.SortFunc(ordered, func(a, b policyAction) int {
		return cmp.Or(cmp.Compare(a.id, b.id), cmp.Compare(a.key, b.key), cmp.Compare(a.asset, b.asset),
			cmp.Compare(a.resource, b.resource), cmp.Compare(a.operation, b.operation))
	})
	for _, k := range ordered {
		out.compare(ctx, adapter, k, p.facts[k], p.pending[k.policySubject])
	}
	return out, nil
}

func collectPolicy(directory inventory.Snapshot, current Report, prior *Matrix) policyEvidence {
	p := policyEvidence{map[policyAction]bool{}, map[policyAction]Decision{}, map[policySubject]string{}}
	present := map[string]inventory.Deployment{}
	covered := map[string]bool{}
	totals := map[string]int{}
	for _, d := range directory.Deployments {
		present[d.Key] = d
		totals[d.SourceID]++
	}
	for _, c := range directory.Coverage {
		covered[c.SourceID] = c.State == "complete" && c.RunID != "" && c.UnknownTimes == 0 &&
			c.Denominator != nil && *c.Denominator == totals[c.SourceID]
	}
	hasKeys := map[policySubject]bool{}
	if prior != nil {
		for _, row := range prior.Rows {
			s := policySubject{row.DeploymentKey, row.DeploymentID, row.AssetID}
			if row.Resource != "" && row.Operation != "" {
				p.keys[policyAction{s, action{row.Resource, row.Operation}}] = true
				hasKeys[s] = true
			}
			d, ok := present[s.key]
			if !ok || d.AssetID != s.asset || d.DeploymentID != s.id {
				p.pending[s] = "deployment_not_current"
				if !hasKeys[s] {
					p.keys[policyAction{policySubject: s}] = true
				}
			}
		}
	}
	observed := map[policySubject]bool{}
	for _, d := range current.Decisions {
		deployment := present[d.DeploymentKey]
		s := policySubject{d.DeploymentKey, d.DeploymentID, deployment.AssetID}
		if deployment.Key == "" || deployment.DeploymentID != d.DeploymentID {
			p.pending[s] = "deployment_not_current"
		}
		if d.Resource == "" || d.Operation == "" {
			p.pending[s] = "deployment_grants_unknown"
			if !hasKeys[s] {
				p.keys[policyAction{policySubject: s}] = true
			}
			continue
		}
		k := policyAction{s, action{d.Resource, d.Operation}}
		if _, duplicate := p.facts[k]; duplicate {
			p.pending[s] = "ambiguous_grant"
			continue
		}
		p.keys[k], p.facts[k], hasKeys[s], observed[s] = true, d, true, true
	}
	for _, d := range directory.Deployments {
		s := policySubject{d.Key, d.DeploymentID, d.AssetID}
		if !hasKeys[s] {
			p.keys[policyAction{policySubject: s}] = true
		}
		matches := directory.Resolve(d.DeploymentID)
		switch {
		case !covered[d.SourceID] || d.AssetID == "" || d.ObservationID == "" || d.ValidFrom.IsZero() || d.ValidFrom.After(current.At) ||
			(d.ValidTo != nil && !current.At.Before(*d.ValidTo)) || len(matches) != 1 || matches[0].Key != d.Key:
			p.pending[s] = "deployment_not_confirmed"
		case current.Approved.State != "complete" || current.Effective.State != "complete" ||
			current.Approved.Schema != ingest.TasksSchema || current.Effective.Schema != ingest.PermissionsSchema ||
			current.Approved.SourceID == current.Effective.SourceID:
			p.pending[s] = "policy_snapshot_unknown"
		case !observed[s]:
			p.pending[s] = "deployment_grants_unknown"
		}
	}
	return p
}

func (m *Matrix) compare(ctx context.Context, adapter PolicyDecider, k policyAction, d Decision, pending string) {
	if pending == "" && d.DeploymentKey != "" && (d.State == "unknown" || len(d.ObservationIDs) == 0 ||
		(d.EffectiveObservedAt != nil && d.EffectiveObservedAt.After(m.At))) {
		pending = "authorization_condition_unknown"
	}
	request := PolicyRequest{TenantID: m.TenantID, Region: m.Region, Scope: m.Scope, At: m.At,
		DeploymentKey: k.key, DeploymentID: k.id, Resource: k.resource, Operation: k.operation}
	check := func(table TableStatus, present bool, condition *bool) PolicyResult {
		if pending != "" {
			return unknown(pending)
		}
		q := request
		q.Table, q.Grant = table, "absent"
		if present {
			q.Grant = "present"
		}
		if condition != nil {
			v := *condition
			q.RequiresApproval = &v
		}
		return decide(ctx, adapter, q)
	}
	excessive, missing := false, false
	for _, scenario := range []string{"approved", "unapproved", "missing"} {
		request.Context = scenario
		want := check(m.Approved, len(d.ApprovedTasks) != 0, d.ApprovedRequiresApproval)
		have := check(m.Effective, d.EffectiveObservedAt != nil, d.EffectiveRequiresApproval)
		m.Rows = append(m.Rows, PolicyCell{
			AssetID: k.asset, DeploymentID: k.id, DeploymentKey: k.key, Resource: k.resource, Operation: k.operation,
			Context: scenario, Approved: want, Effective: have, ObservationIDs: append([]string{}, d.ObservationIDs...),
		})
		m.Summary.Total++
		switch have.Decision {
		case "allow":
			m.Summary.Allowed++
			excessive = excessive || want.Decision == "deny"
		case "deny":
			m.Summary.Denied++
			missing = missing || want.Decision == "allow"
		default:
			m.Summary.Unknown++
		}
	}
	// Count discrepancies per deployment action, independently of the number
	// of contexts that exposed them.
	if excessive {
		m.Summary.Excessive++
	}
	if missing {
		m.Summary.RequiredMissing++
	}
}
