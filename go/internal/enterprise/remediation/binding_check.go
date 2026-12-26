package remediation

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// CheckBindings reproduces the archived proposal at its original checkpoint,
// then compares a separate observation with the selected current source runs.
// The result is neither a new executable plan nor a verification record.
func CheckBindings(ctx context.Context, plan Plan, baseline risk.Case, q inventory.Query, policy ingest.Policy,
	batches []ingest.Batch, change ChangeAnchor, raw []byte) (BindingCheck, error) {
	if plan.Scope != risk.ScopeFor(q) || policy.TenantID != q.TenantID || policy.Region != q.Region ||
		change.PlanRef != plan.ID || !ingest.EvidenceReference(change.ChangeID) || !ingest.EvidenceReference(change.ExecutorRef) ||
		!ingest.EvidenceReference(change.EffectiveRevision) || change.EffectiveRevision == plan.Effective.SourceRevision ||
		!change.ExecutedAt.After(plan.At) || !change.ExecutedAt.Before(plan.Template.ReviewExpiresAt) || change.ExecutedAt.After(q.At) {
		return BindingCheck{}, errors.New("expected a scoped receipt binding the original plan to a new effective revision")
	}
	b, authority, err := readBindings(raw, plan.Scope, policy, change)
	if err != nil {
		return BindingCheck{}, err
	}
	original := q
	original.At = plan.At
	before, err := assessBindings(ctx, original, policy.Sources, batches)
	if err != nil {
		return BindingCheck{}, err
	}
	replayed, err := Preview(plan.Template, baseline, before.directory, before.grants, policy.CaseOwnerFor(q.Scope))
	if err != nil || !reflect.DeepEqual(plan, replayed) {
		return BindingCheck{}, errors.New("archived proposal does not match the recorded case and baseline evidence")
	}
	i := slices.IndexFunc(replayed.Alternatives, func(a Alternative) bool {
		return a.Strategy == "split_by_task" && a.Status == "ready_for_review" && !a.RemoveSharedWrite
	})
	if i < 0 || len(replayed.Alternatives[i].BindingChanges) == 0 {
		return BindingCheck{}, errors.New("expected a reviewable split with specific deployment changes")
	}
	after, err := assessBindings(ctx, q, policy.Sources, batches)
	if err != nil {
		return BindingCheck{}, err
	}
	digest, err := evidence.HashJSON(raw)
	if err != nil {
		return BindingCheck{}, err
	}
	out := BindingCheck{
		Schema: BindingCheckSchema, Mode: "synthetic", ReadOnly: true, Scope: plan.Scope, At: q.At.UTC(),
		PlanRef: plan.ID, CaseID: plan.CaseID, CaseRevision: plan.CaseRevision, ChangeID: change.ChangeID, ExecutedAt: change.ExecutedAt.UTC(),
		BaselineRevision: plan.Effective.SourceRevision, ExpectedRevision: change.EffectiveRevision,
		Directory: after.directory.Coverage, Approved: after.grants.Approved, Effective: after.grants.Effective,
		BindingSource: b.SourceID, BindingAuthority: authority, BindingBatch: b.BatchID, BindingRevision: b.EffectiveRevision, BindingDigest: digest,
		ObservedAt: b.ObservedAt.UTC(), AvailableAt: b.AvailableAt.UTC(), AllowedFields: []string{"binding"}, Results: []BindingResult{},
	}
	state := out.compare(replayed.Template, replayed.Alternatives[i].BindingChanges, b, before, after, batches)
	out.State, out.Reason = state.state, state.reason
	out.ID, err = evidence.HashValue(out)
	return out, err
}

func (r *BindingCheck) compare(t Template, allowed []BindingChange, b BindingSnapshot, before, after checkpoint, batches []ingest.Batch) finding {
	switch {
	case !r.At.Before(t.ReviewExpiresAt):
		return drift("review_window_expired")
	case !b.Complete || b.ObservedAt.Before(r.ExecutedAt) || b.AvailableAt.After(r.At):
		return pending("binding_snapshot_incomplete_or_stale")
	case b.EffectiveRevision != r.ExpectedRevision:
		return drift("binding_revision_mismatch")
	}
	original, gap := before.collect(batches, time.Time{}, "")
	if gap.state != "" {
		return gap
	}
	current, gap := after.collect(batches, r.ExecutedAt, r.ExpectedRevision)
	if gap.state != "" {
		return gap
	}
	if len(current) != len(original) {
		return drift("deployment_population_changed")
	}
	observed := map[string]ObservedBinding{}
	refs := map[string]bool{}
	for _, row := range b.Bindings {
		if original[row.DeploymentID] == nil {
			return drift("binding_outside_template")
		}
		if observed[row.DeploymentID].DeploymentID != "" || refs[row.ObservationID] {
			return pending("ambiguous_binding_observation")
		}
		observed[row.DeploymentID] = row
		refs[row.ObservationID] = true
	}
	moves := map[string]BindingChange{}
	for _, move := range allowed {
		moves[move.DeploymentID] = move
	}
	changes := []BindingChange{}
	var blocked finding
	for _, target := range t.Targets {
		id := target.DeploymentID
		move, planned := moves[id]
		row := BindingResult{DeploymentID: id, DeploymentKey: before.directory.Resolve(id)[0].Key, Release: target.Release,
			Expected: t.SharedBinding, Observed: observed[id].Binding, Evidence: []string{}}
		if planned {
			row.Expected = move.To
		}
		if current[id] != nil {
			row.Evidence = slices.Clone(current[id].refs)
		}
		if row.Observed != "" {
			row.Evidence = append(row.Evidence, observed[id].ObservationID)
		}
		result := row.check(t, planned, original[id], current[id], observed[id])
		row.State, row.Reason = result.state, result.reason
		r.Results = append(r.Results, row)
		switch result.state {
		case "remaining":
			changes = append(changes, move)
		case "replan":
			blocked = result
		case "needs_evidence":
			if blocked.state == "" {
				blocked = result
			}
		}
	}
	if blocked.state != "" {
		return blocked
	}
	r.BindingChanges = changes
	if len(changes) == 0 {
		return finding{"satisfied", "all_bindings_match"}
	}
	return finding{"remaining", "original_bindings_remaining"}
}

func (r BindingResult) check(t Template, planned bool, before, after *bindingFacts, read ObservedBinding) finding {
	switch {
	case after == nil:
		return drift("deployment_identity_changed")
	case !slices.Equal(before.fixed, after.fixed):
		return drift("non_target_facts_changed")
	case r.Observed == "":
		return pending("binding_observation_missing")
	case read.Release != r.Release:
		return drift("deployment_release_changed")
	case planned && read.Binding == r.Expected:
		if len(after.updates) != 0 {
			return drift("update_still_effective")
		}
		return finding{"satisfied", "read_only_binding_confirmed"}
	case read.Binding != t.SharedBinding:
		return drift("unexpected_binding")
	case !slices.Equal(before.updates, after.updates):
		return drift("shared_grant_changed")
	case planned:
		return finding{"remaining", "original_binding_confirmed"}
	default:
		return finding{"protected", "original_binding_preserved"}
	}
}
