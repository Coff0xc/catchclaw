package supply

import (
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const ChangeSchema = "catchclaw.supply-change/v1"

type Change struct {
	Schema   string       `json:"schema"`
	TenantID string       `json:"tenant_id"`
	Region   string       `json:"region"`
	Scope    ingest.Scope `json:"scope"`
	ingest.SupplyBinding
	ingest.SupplyComponent
	AdvisoryID       string    `json:"advisory_id"`
	ChangeRef        string    `json:"change_ref"`
	ExpectedVersion  string    `json:"expected_version"`
	ExpectedRevision string    `json:"expected_revision"`
	BusinessCheck    string    `json:"business_check_ref"`
	AppliedAt        time.Time `json:"applied_at"`
}

func (c Change) caseID() (string, error) {
	return evidence.HashValue(struct {
		Tenant, Region string
		Scope          ingest.Scope
		Binding        ingest.SupplyBinding
		Component      ingest.SupplyComponent
		Advisory       string
	}{c.TenantID, c.Region, c.Scope, c.SupplyBinding, c.SupplyComponent, c.AdvisoryID})
}

type BusinessResult struct {
	Coverage sourceview.Coverage  `json:"coverage"`
	Outcome  string               `json:"outcome,omitempty"`
	Reason   string               `json:"reason_code"`
	Evidence *sourceview.Citation `json:"evidence,omitempty"`
}

type Verification struct {
	Schema           string         `json:"schema"`
	CaseID           string         `json:"case_id"`
	Change           Change         `json:"change"`
	Decision         string         `json:"decision"`
	CloseRecommended bool           `json:"close_recommended"`
	Reason           string         `json:"reason_code"`
	Baseline         Report         `json:"baseline"`
	Readback         Report         `json:"readback"`
	Business         BusinessResult `json:"business"`
	FollowUp         *Report        `json:"follow_up,omitempty"`
}

func Verify(q Query, points sourceview.Checkpoints, change Change, policy ingest.Policy, batches []ingest.Batch) (Verification, error) {
	if q.KnownAt.IsZero() {
		q.KnownAt = q.At
	}
	if !points.FollowAt.IsZero() && points.FollowKnownAt.IsZero() {
		points.FollowKnownAt = points.FollowAt
	}
	if change.Schema != ChangeSchema || change.TenantID != q.TenantID || change.Region != q.Region || change.Scope != q.Scope ||
		!change.SupplyBinding.Valid() || !change.SupplyComponent.Valid() || change.SupplySlot != q.SupplySlot ||
		q.AdvisoryID != change.AdvisoryID || !ingest.EvidenceReference(change.AdvisoryID) || !ingest.EvidenceReference(change.ChangeRef) ||
		!ingest.EvidenceReference(change.ExpectedVersion) || !ingest.EvidenceReference(change.ExpectedRevision) || !ingest.EvidenceReference(change.BusinessCheck) ||
		points.BeforeAt.IsZero() || !points.BeforeAt.Before(change.AppliedAt) || points.BeforeKnownAt.After(change.AppliedAt) ||
		!change.AppliedAt.Before(q.At) || points.FollowAt.IsZero() != points.FollowKnownAt.IsZero() ||
		(!points.FollowAt.IsZero() && (!q.At.Before(points.FollowAt) || points.FollowKnownAt.Before(points.FollowAt) || points.FollowKnownAt.Before(q.KnownAt))) {
		return Verification{}, fmt.Errorf("verification requires the scoped change, dependency, advisory and ordered cutoffs")
	}
	change.AppliedAt = change.AppliedAt.UTC()
	before := q
	before.At, before.KnownAt = points.BeforeAt, points.BeforeKnownAt
	baseline, err := Discover(before, policy, batches)
	if err != nil {
		return Verification{}, err
	}
	readback, err := Discover(q, policy, batches)
	if err != nil {
		return Verification{}, err
	}
	checks, err := sourceview.Read[ingest.SupplyBusinessCheck](q.Query, policy, batches, "business", ingest.SupplyBusinessSchema, ingest.SupplyBusinessKind)
	if err != nil {
		return Verification{}, err
	}
	id, err := change.caseID()
	if err != nil {
		return Verification{}, err
	}
	out := Verification{Schema: "catchclaw.supply-verification/v1", CaseID: id, Change: change,
		Baseline: baseline, Readback: readback, Business: businessResult(change, checks)}
	out.Decision, out.Reason = out.assess()
	if out.Decision == "ready_to_close" && !points.FollowAt.IsZero() {
		follow := q
		follow.At, follow.KnownAt = points.FollowAt, points.FollowKnownAt
		later, err := Discover(follow, policy, batches)
		if err != nil {
			return Verification{}, err
		}
		out.FollowUp = &later
		out.Decision, out.Reason = assessFollowUp(change, readback.At, later.Findings[0])
	}
	out.CloseRecommended = out.Decision == "ready_to_close"
	return out, nil
}

func (v Verification) assess() (string, string) {
	before, after := v.Baseline.Findings[0], v.Readback.Findings[0]
	switch {
	case before.Decision != "affected" || !boundTo(v.Change, before):
		return "needs_evidence", "affected_baseline_missing"
	case !boundTo(v.Change, after) || !runtimeAfter(after, v.Change.AppliedAt):
		return "needs_evidence", "fresh_bound_runtime_missing"
	case after.Decision == "affected":
		return "failed", "deployment_still_affected"
	case after.Runtime.ResolvedVersion != v.Change.ExpectedVersion || after.Runtime.EffectiveRevision != v.Change.ExpectedRevision:
		return "needs_evidence", "effective_version_or_revision_mismatch"
	case after.Decision != "fixed":
		return "needs_evidence", "vendor_fix_not_confirmed"
	case !sourceview.Independent(append(slices.Clone(v.Readback.Coverage), v.Business.Coverage)):
		return "needs_evidence", "business_source_not_independent"
	case v.Business.Outcome == "failed":
		return "failed", "business_regression"
	case v.Business.Outcome != "passed":
		return "needs_evidence", "business_result_not_confirmed"
	default:
		return "ready_to_close", "fixed_version_and_business_verified"
	}
}

// ConsistentDecision checks the claimed decision using the report's evidence.
// Independent verification still requires the original exports.
func (v Verification) ConsistentDecision() bool {
	id, err := v.Change.caseID()
	if err != nil || id != v.CaseID || !ingest.EvidenceReference(v.Change.ExpectedRevision) ||
		!ingest.EvidenceReference(v.Change.ExpectedVersion) || !ingest.EvidenceReference(v.Change.BusinessCheck) ||
		!ingest.EvidenceReference(v.Change.AdvisoryID) || len(v.Baseline.Findings) != 1 || len(v.Readback.Findings) != 1 {
		return false
	}
	switch v.Business.Outcome {
	case "passed", "failed", "unknown":
		if v.Business.Reason != "independent_business_result" || v.Business.Evidence == nil || !v.Business.Evidence.ObservedAt.After(v.Change.AppliedAt) {
			return false
		}
	case "":
		if v.Business.Reason == "" {
			return false
		}
	default:
		return false
	}
	decision, reason := v.assess()
	if v.FollowUp != nil {
		if decision != "ready_to_close" || len(v.FollowUp.Findings) != 1 {
			return false
		}
		decision, reason = assessFollowUp(v.Change, v.Readback.At, v.FollowUp.Findings[0])
	}
	return decision == v.Decision && reason == v.Reason && v.CloseRecommended == (decision == "ready_to_close")
}

func boundTo(change Change, f Finding) bool {
	return f.Dependency != nil && f.Runtime != nil && f.Dependency.SupplyBinding == change.SupplyBinding && f.Dependency.SupplyComponent == change.SupplyComponent
}

func runtimeAfter(f Finding, cutoff time.Time) bool {
	return slices.ContainsFunc(f.Evidence, func(c sourceview.Citation) bool {
		return c.Role == "runtime" && c.ObservedAt.After(cutoff)
	})
}

func businessResult(change Change, view sourceview.Snapshot[ingest.SupplyBusinessCheck]) BusinessResult {
	result := BusinessResult{Coverage: view.Coverage}
	var hits []sourceview.Row[ingest.SupplyBusinessCheck]
	for _, row := range view.Rows {
		if row.Fact.SupplyBinding == change.SupplyBinding && row.Fact.SupplyComponent == change.SupplyComponent && row.Fact.CheckRef == change.BusinessCheck {
			hits = append(hits, row)
		}
	}
	if result.Reason = uniqueReason(view.Coverage, len(hits)); result.Reason != "" {
		return result
	}
	row := hits[0]
	result.Evidence = &row.Proof
	if !row.Proof.ObservedAt.After(change.AppliedAt) || row.Fact.ResolvedVersion != change.ExpectedVersion || row.Fact.EffectiveRevision != change.ExpectedRevision {
		result.Reason = "business_cutoff_or_revision_mismatch"
		return result
	}
	result.Outcome, result.Reason = row.Fact.Outcome, "independent_business_result"
	return result
}

func assessFollowUp(change Change, cutoff time.Time, f Finding) (string, string) {
	if !boundTo(change, f) || !runtimeAfter(f, cutoff) {
		return "needs_evidence", "fresh_follow_up_missing"
	}
	if f.Decision == "affected" {
		return "reopened", "affected_dependency_recurred"
	}
	if f.Decision == "fixed" && f.Runtime.ResolvedVersion == change.ExpectedVersion && f.Runtime.EffectiveRevision == change.ExpectedRevision {
		return "ready_to_close", "verified_release_still_effective"
	}
	return "needs_evidence", "follow_up_release_requires_review"
}
