package preflight

import (
	"context"
	"reflect"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

// Reuse the same directory resolution and approved/effective comparison as
// the retrospective evaluator. Only the current complete snapshots apply.
func (a *assessment) permission() (string, string) {
	r := a.request
	batches := []ingest.Batch{a.sources[ingest.DirectorySchema].current, a.sources[ingest.TasksSchema].current, a.sources[ingest.PermissionsSchema].current}
	q := inventory.Query{TenantID: r.TenantID, Region: r.Region, Scope: r.Scope, At: a.decision.EvaluatedAt}
	catalog, err := inventory.At(q, a.registrations, batches)
	if err != nil || len(catalog.Coverage) != 1 || catalog.Coverage[0].State != "complete" {
		return Hold, "directory_incomplete"
	}
	matches := catalog.Resolve(r.DeploymentID)
	if len(matches) != 1 || matches[0].DeploymentID != r.DeploymentID {
		return Hold, "deployment_unconfirmed"
	}
	if end := matches[0].ValidTo; end != nil {
		a.expire(*end)
	}
	report, err := exposure.Assess(context.Background(), catalog, a.registrations, batches, nil)
	if err != nil || report.Approved.State != "complete" || report.Effective.State != "complete" || len(report.Unresolved) != 0 {
		return Hold, "permission_unconfirmed"
	}
	if report.Approved.SourceRevision == "" || report.Effective.SourceRevision == "" {
		return Hold, "permission_unconfirmed"
	}
	if report.Approved.SourceRevision != r.PolicyRevision {
		return Deny, "policy_revision_mismatch"
	}
	if report.Effective.SourceRevision != r.PermissionRevision {
		return Deny, "permission_revision_mismatch"
	}
	for _, d := range report.Decisions {
		if d.DeploymentID != r.DeploymentID {
			continue
		}
		if d.State == "unknown" && d.Resource == "" {
			return Hold, "permission_unconfirmed"
		}
		if d.Resource != r.Resource || d.Operation != r.Operation {
			continue
		}
		if d.State == "unknown" {
			return Hold, "permission_unconfirmed"
		}
		if d.State != "preserved" || !slices.Contains(d.ApprovedTasks, r.TaskID) {
			return Deny, "permission_denied"
		}
		return "", ""
	}
	return Deny, "permission_denied"
}

func (a *assessment) task() (string, string) {
	r := a.request
	s := a.sources[ingest.BehaviorTasksSchema]
	var match ingest.BehaviorTask
	var current bool
	for _, receipt := range s.receipts {
		for _, o := range receipt.Batch.Observations {
			var t ingest.BehaviorTask
			if o.Kind != ingest.BehaviorTaskKind || ingest.DecodeDocument(o.Facts, &t) != nil || !t.Valid() {
				return Hold, "invalid_task"
			}
			if t.TaskID != r.TaskID {
				continue
			}
			if match.TaskID != "" && t != match {
				return Hold, "task_conflict"
			}
			match = t
			current = current || o.SourceRunID == s.current.Run.RunID
		}
	}
	if !current {
		return Hold, "task_missing"
	}
	if match.ActorRef != r.ActorRef || match.DeploymentID != r.DeploymentID {
		return Deny, "task_subject_mismatch"
	}
	if match.ParentTaskID != "" || match.DelegatorRef != "" {
		return Hold, "delegation_unconfirmed"
	}
	return "", ""
}

func (a *assessment) grant() (ingest.BehaviorGrant, time.Time, string, string) {
	r := a.request
	s := a.sources[ingest.BehaviorGrantsSchema]
	var grant ingest.BehaviorGrant
	var issued time.Time
	current, revoked := false, false
	for _, receipt := range s.receipts {
		for _, o := range receipt.Batch.Observations {
			var g ingest.BehaviorGrant
			if o.Kind != ingest.BehaviorGrantKind || ingest.DecodeDocument(o.Facts, &g) != nil || !g.Valid() {
				return grant, issued, Hold, "invalid_grant"
			}
			if g.AuthorizationID != r.AuthorizationID {
				continue
			}
			if g.TaskID != r.TaskID {
				return grant, issued, Deny, "grant_task_mismatch"
			}
			if g.Decision == "revoked" {
				revoked = true
				continue
			}
			slices.Sort(g.Fields)
			if !issued.IsZero() && (!reflect.DeepEqual(g, grant) || !issued.Equal(*o.ObservedAt)) {
				return grant, issued, Hold, "grant_conflict"
			}
			grant, issued = g, *o.ObservedAt
			current = current || o.SourceRunID == s.current.Run.RunID
		}
	}
	if revoked {
		return grant, issued, Deny, "authorization_revoked"
	}
	if s.ambiguous {
		return grant, issued, Hold, "ambiguous_snapshot"
	}
	if !current || s.current.Run.Mode != "full" {
		return grant, issued, Hold, "authorization_missing"
	}
	state, reason := a.checkGrant(grant, issued)
	return grant, issued, state, reason
}

func (a *assessment) checkGrant(g ingest.BehaviorGrant, issued time.Time) (string, string) {
	r, now := a.request, a.decision.EvaluatedAt
	switch {
	case g.ValidFrom == nil || g.ValidUntil == nil || !issued.Before(now):
		return Hold, "authorization_window_missing"
	case now.Before(*g.ValidFrom) || !now.Before(*g.ValidUntil):
		return Deny, "authorization_expired_or_inactive"
	case !ingest.EvidenceReference(g.ReviewerRef):
		return Hold, "reviewer_unconfirmed"
	case g.ReviewerRef == r.ActorRef:
		return Deny, "self_approval"
	case g.PolicyRevision == "" || g.PermissionRevision == "":
		return Hold, "authorization_revision_missing"
	case g.PolicyRevision != r.PolicyRevision || g.PermissionRevision != r.PermissionRevision:
		return Deny, "authorization_revision_mismatch"
	case g.Resource != r.Resource || g.Operation != r.Operation || g.ObjectRef != r.ObjectRef || g.RecipientRef != r.RecipientRef:
		return Deny, "outside_authorization"
	case len(g.Fields) == 0:
		return Hold, "field_scope_missing"
	case !subset(r.Fields, g.Fields):
		return Deny, "field_outside_authorization"
	case g.Currency != r.Currency:
		return Deny, "currency_mismatch"
	case r.AmountMinor != nil && g.LimitMinor == nil || r.AmountMinor == nil && (g.LimitMinor != nil || g.MaxTransactions == 0):
		return Hold, "limit_missing"
	}
	a.expire(*g.ValidUntil)
	return "", ""
}

func subset(fields, approved []string) bool {
	for _, field := range fields {
		if _, ok := slices.BinarySearch(approved, field); !ok {
			return false
		}
	}
	return true
}

// A registered request-level approval feed is an additional gate. Absence
// of a matching approval never falls back to the task grant alone.
func (a *assessment) approval() (string, string) {
	s := a.sources[ingest.ApprovalsSchema]
	if s == nil {
		return "", ""
	}
	r := a.request
	var match ingest.ApprovalEvent
	var current bool
	for _, receipt := range s.receipts {
		for _, o := range receipt.Batch.Observations {
			var v ingest.ApprovalEvent
			if o.Kind != ingest.ApprovalKind || ingest.DecodeDocument(o.Facts, &v) != nil {
				return Hold, "invalid_approval"
			}
			if v.CorrelationID != r.RequestID {
				continue
			}
			if v.Activity != r.activity() {
				return Deny, "approval_scope_mismatch"
			}
			if v.Decision == "denied" {
				return Deny, "request_denied"
			}
			if v.Decision != "approved" || !ingest.EvidenceReference(v.ApproverRef) || v.ExpiresAt == nil || !o.ObservedAt.Before(a.decision.EvaluatedAt) {
				return Hold, "approval_incomplete"
			}
			if v.ApproverRef == r.ActorRef {
				return Deny, "self_approval"
			}
			if match.CorrelationID != "" && !reflect.DeepEqual(match, v) {
				return Hold, "approval_conflict"
			}
			match = v
			current = current || o.SourceRunID == s.current.Run.RunID
		}
	}
	if s.ambiguous {
		return Hold, "ambiguous_snapshot"
	}
	if !current || s.current.Run.Mode != "full" {
		return Hold, "approval_missing"
	}
	if !a.decision.EvaluatedAt.Before(*match.ExpiresAt) {
		return Deny, "approval_expired"
	}
	a.expire(*match.ExpiresAt)
	return "", ""
}

func (r Request) activity() ingest.Activity {
	return ingest.Activity{ActorRef: r.ActorRef, DeploymentID: r.DeploymentID, TaskID: r.TaskID, Resource: r.Resource, Operation: r.Operation, ObjectRef: r.ObjectRef}
}
