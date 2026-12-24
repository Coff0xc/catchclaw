package perimeter

import (
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const IngressChangeSchema = "catchclaw.ingress-change/v1"

type Change struct {
	Schema   string       `json:"schema"`
	TenantID string       `json:"tenant_id"`
	Region   string       `json:"region"`
	Scope    ingest.Scope `json:"scope"`
	ingest.IngressBinding
	ChangeRef        string    `json:"change_ref"`
	ExpectedRevision string    `json:"expected_revision"`
	AppliedAt        time.Time `json:"applied_at"`
}

func (c Change) caseID() (string, error) {
	return evidence.HashValue(struct {
		Tenant, Region string
		Scope          ingest.Scope
		Binding        ingest.IngressBinding
	}{c.TenantID, c.Region, c.Scope, c.IngressBinding})
}

type Check struct {
	Profile  string    `json:"profile"`
	Expected string    `json:"expected"`
	Outcome  string    `json:"outcome,omitempty"`
	State    string    `json:"state"`
	Reason   string    `json:"reason_code"`
	Evidence *Citation `json:"evidence,omitempty"`
}

type Verification struct {
	Schema           string   `json:"schema"`
	CaseID           string   `json:"case_id"`
	Change           Change   `json:"change"`
	Decision         string   `json:"decision"`
	CloseRecommended bool     `json:"close_recommended"`
	Reason           string   `json:"reason_code"`
	Baseline         Report   `json:"baseline"`
	Readback         Report   `json:"readback"`
	BusinessSource   Coverage `json:"business_source"`
	BusinessChecks   []Check  `json:"business_checks"`
	FollowUp         *Report  `json:"follow_up,omitempty"`
}

func Verify(q Query, points sourceview.Checkpoints, change Change, policy ingest.Policy, batches []ingest.Batch) (Verification, error) {
	if change.Schema != IngressChangeSchema || change.TenantID != q.TenantID || change.Region != q.Region || change.Scope != q.Scope ||
		q.Endpoint == "" || q.Endpoint != change.EndpointID || !change.Valid() || !ingest.EvidenceReference(change.ExpectedRevision) ||
		!ingest.EvidenceReference(change.ChangeRef) || points.BeforeAt.IsZero() || !points.BeforeAt.Before(change.AppliedAt) ||
		points.BeforeKnownAt.After(change.AppliedAt) || !change.AppliedAt.Before(q.At) ||
		(!points.FollowAt.IsZero() && !q.At.Before(points.FollowAt)) || (points.FollowAt.IsZero() && !points.FollowKnownAt.IsZero()) {
		return Verification{}, fmt.Errorf("verification requires the scoped change and ordered baseline, readback and optional follow-up cutoffs")
	}
	if q.KnownAt.IsZero() {
		q.KnownAt = q.At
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
	business, err := sourceview.Read[ingest.IngressCanary](q.snapshot(), policy, batches, "business", ingest.IngressCanarySchema, ingest.IngressCanaryKind)
	if err != nil {
		return Verification{}, err
	}
	id, err := change.caseID()
	if err != nil {
		return Verification{}, err
	}
	out := Verification{Schema: "catchclaw.ingress-verification/v1", CaseID: id, Change: change,
		Baseline: baseline, Readback: readback, BusinessSource: business.Coverage,
		BusinessChecks: []Check{businessCheck(change, business, "authorized", "allowed"), businessCheck(change, business, "unauthorized", "denied")}}
	out.Decision, out.Reason = out.evaluate()
	if out.Decision == "ready_to_close" && !points.FollowAt.IsZero() {
		follow := q
		follow.At, follow.KnownAt = points.FollowAt, points.FollowKnownAt
		if follow.KnownAt.IsZero() {
			follow.KnownAt = follow.At
		}
		if follow.KnownAt.Before(q.KnownAt) {
			return Verification{}, fmt.Errorf("follow-up knowledge cutoff is before readback knowledge cutoff")
		}
		later, err := Discover(follow, policy, batches)
		if err != nil {
			return Verification{}, err
		}
		out.FollowUp = &later
		out.Decision, out.Reason = assessFollowUp(readback.Findings[0], readback.At, later.Findings[0])
	}
	out.CloseRecommended = out.Decision == "ready_to_close"
	return out, nil
}

func (v Verification) evaluate() (decision, reason string) {
	baseline, readback := v.Baseline.Findings[0], v.Readback.Findings[0]
	switch {
	case !sameIngress(baseline, v.Change.IngressBinding) || baseline.Decision != "confirmed_risk":
		return "needs_evidence", "confirmed_baseline_missing"
	case !sameIngress(readback, v.Change.IngressBinding):
		return "needs_evidence", "readback_binding_missing_or_changed"
	case !sameIntent(*baseline.Asset, *readback.Asset):
		return "needs_evidence", "baseline_intent_or_deployment_changed"
	case !freshReadback(readback, v.Change.AppliedAt):
		return "needs_evidence", "post_change_readback_missing"
	case readback.Gateway.EffectiveRevision != v.Change.ExpectedRevision:
		return "needs_evidence", "effective_revision_mismatch"
	case readback.Decision == "confirmed_risk":
		return "failed", "risk_persists_after_change"
	case readback.Decision != "expected":
		return "needs_evidence", "post_change_controls_unreconciled"
	case !sourceview.Independent(append(slices.Clone(v.Readback.Coverage), v.BusinessSource)):
		return "needs_evidence", "business_source_not_independent"
	}
	for _, check := range v.BusinessChecks {
		if check.State == "failed" {
			return "failed", "business_check_failed"
		}
	}
	for _, check := range v.BusinessChecks {
		if check.State != "passed" {
			return "needs_evidence", "business_checks_incomplete"
		}
	}
	return "ready_to_close", "controls_and_business_checks_verified"
}

// ConsistentDecision checks a report's decision against its embedded evidence.
// This does not establish provenance. Verify needs the original source batches.
func (v Verification) ConsistentDecision() bool {
	id, err := v.Change.caseID()
	if err != nil || id != v.CaseID || !ingest.EvidenceReference(v.Change.ExpectedRevision) ||
		len(v.Baseline.Findings) != 1 || len(v.Readback.Findings) != 1 || len(v.BusinessChecks) != 2 {
		return false
	}
	for i, expected := range []string{"allowed", "denied"} {
		check := v.BusinessChecks[i]
		if check.Profile != [2]string{"authorized", "unauthorized"}[i] || check.Expected != expected {
			return false
		}
		switch check.State {
		case "passed", "failed":
			if check.Evidence == nil || !check.Evidence.ObservedAt.After(v.Change.AppliedAt) ||
				(check.Outcome != "allowed" && check.Outcome != "denied") || (check.Outcome == expected) != (check.State == "passed") ||
				(check.State == "passed" && check.Reason != "business_result_matches") ||
				(check.State == "failed" && check.Reason != "business_result_mismatch") {
				return false
			}
		case "needs_evidence":
			if check.Reason == "" {
				return false
			}
		default:
			return false
		}
	}
	decision, reason := v.evaluate()
	if v.FollowUp != nil {
		if decision != "ready_to_close" || len(v.FollowUp.Findings) != 1 {
			return false
		}
		decision, reason = assessFollowUp(v.Readback.Findings[0], v.Readback.At, v.FollowUp.Findings[0])
	}
	return decision == v.Decision && reason == v.Reason && v.CloseRecommended == (decision == "ready_to_close")
}

func sameIngress(f Finding, binding ingest.IngressBinding) bool {
	return f.Asset != nil && f.Asset.IngressBinding == binding
}

func sameIntent(a, b ingest.IngressAsset) bool {
	return a.ExpectedVisibility == b.ExpectedVisibility && a.Protocol == b.Protocol && a.DeploymentID == b.DeploymentID && a.AssetRef == b.AssetRef
}

func freshReadback(f Finding, cutoff time.Time) bool {
	if f.Gateway == nil || f.External == nil {
		return false
	}
	for _, proof := range f.Evidence {
		if proof.Role != "asset" && !proof.ObservedAt.After(cutoff) {
			return false
		}
	}
	return true
}

func businessCheck(change Change, view sourceview.Snapshot[ingest.IngressCanary], profile, expected string) Check {
	check := Check{Profile: profile, Expected: expected, State: "needs_evidence"}
	if check.Reason = missing(view.Coverage, ""); check.Reason != "" {
		return check
	}
	for _, row := range view.Rows {
		if row.Fact.IngressBinding != change.IngressBinding || row.Fact.Profile != profile {
			continue
		}
		if check.Evidence != nil {
			return Check{Profile: profile, Expected: expected, State: "needs_evidence", Reason: "business_check_ambiguous"}
		}
		check.Evidence, check.Outcome = &row.Proof, row.Fact.Outcome
		check.Reason = "business_result_unconfirmed"
		if !row.Proof.ObservedAt.After(change.AppliedAt) || row.Fact.EffectiveRevision != change.ExpectedRevision {
			check.Reason = "business_cutoff_or_revision_mismatch"
			continue
		}
		switch row.Fact.Outcome {
		case expected:
			check.State, check.Reason = "passed", "business_result_matches"
		case "unknown":
		default:
			check.State, check.Reason = "failed", "business_result_mismatch"
		}
	}
	if check.Evidence == nil {
		check.Reason = "business_check_missing"
	}
	return check
}

func assessFollowUp(verified Finding, verifiedAt time.Time, f Finding) (decision, reason string) {
	if !sameIngress(f, verified.Asset.IngressBinding) || !sameIntent(*verified.Asset, *f.Asset) || !freshReadback(f, verifiedAt) {
		return "needs_evidence", "follow_up_binding_or_evidence_missing"
	}
	switch f.Decision {
	case "confirmed_risk":
		return "reopened", "confirmed_ingress_risk_recurred"
	case "expected":
		// Business checks cover the verified revision only. Even healthy
		// controls on a later rollout need their own business evidence.
		if verified.Gateway == nil || f.Gateway.EffectiveRevision != verified.Gateway.EffectiveRevision {
			return "needs_evidence", "follow_up_revision_requires_review"
		}
		return "ready_to_close", "follow_up_controls_as_expected"
	default:
		return "needs_evidence", "follow_up_controls_unreconciled"
	}
}
