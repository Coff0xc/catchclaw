package crmreview

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Evaluate consumes a single synthetic bundle. It never accepts a caller's
// assessment, plan or expected decision. The synthetic receipt is checked
// against a second normalization, plan calculation and native verification.
func Evaluate(raw []byte) (Report, error) {
	in, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	m, err := in.normalize()
	if err != nil {
		return Report{}, err
	}
	ctx := context.Background()
	baseline, _ := m.known(in.BaselineAt)
	r, err := in.assess(ctx, m.policy, baseline)
	if err != nil {
		return Report{}, err
	}
	if r.Plan.ID != in.Change.PlanRef {
		return Report{}, errors.New("CRM receipt does not bind the reproduced baseline plan")
	}
	batches, _ := m.known(in.VerifyAt)
	if err := in.verify(ctx, &r, m.policy, batches); err != nil {
		return Report{}, err
	}
	if err := replay(ctx, raw, &r); err != nil {
		return Report{}, err
	}
	for _, b := range m.all {
		phase := "baseline"
		switch {
		case b.proof.AvailableAt.After(in.VerifyAt):
			phase = "followup"
		case b.proof.AvailableAt.After(in.BaselineAt):
			phase = "verification"
		}
		r.Sources = append(r.Sources, Source{
			SourceID: b.Run.SourceID, RunID: b.Run.RunID, Digest: b.Run.InputDigest,
			EndedAt: *b.Run.EndedAt, AvailableAt: b.proof.AvailableAt, Phase: phase,
		})
	}
	r.applyReview(in, m)
	if len(m.all) > len(batches) {
		if err := r.follow(ctx, in, m); err != nil {
			return Report{}, err
		}
	}
	if r.CloseRecommended && !r.KnownAt.Before(r.Plan.Template.ReviewExpiresAt) {
		r.CloseRecommended = false
		r.Decision = "needs_evidence"
	}
	r.checkApproval(in, m.policy)
	r.describe()
	return r, nil
}

func (in Input) assess(ctx context.Context, p ingest.Policy, batches []ingest.Batch) (Report, error) {
	q := in.query(in.BaselineAt)
	catalog, config, err := verification.AssessSnapshot(ctx, q, p.Sources, batches)
	if err != nil {
		return Report{}, errors.New("CRM baseline inventory or permission evidence is invalid")
	}
	owner := p.CaseOwnerFor(q.Scope)
	cases, err := risk.Reconcile(in.Scope, catalog, config, owner, nil)
	if err != nil || len(cases) != 1 {
		return Report{}, errors.New("expected one reproducible CRM out-of-task case")
	}
	// A new isolated CLI ledger records this sole case at sequence one.
	c := cases[0]
	c.Revision = 1
	plan, err := remediation.Preview(in.Template, c, catalog, config, owner)
	if err != nil {
		return Report{}, errors.New("CRM template does not reproduce a complete baseline preview")
	}
	return Report{
		Schema: Schema, Mode: "synthetic", ReadOnly: true, TenantID: q.TenantID, Region: q.Region, Environment: q.Scope.Environment,
		Connector: q.Scope.Connector, At: in.At, KnownAt: in.KnownAt,
		Inventory: catalog, Exposure: config, Baseline: c, Plan: plan,
	}, nil
}

func (in Input) verify(ctx context.Context, r *Report, p ingest.Policy, batches []ingest.Batch) error {
	q := in.query(in.VerifyAt)
	catalog, config, err := verification.AssessSnapshot(ctx, q, p.Sources, batches)
	if err != nil {
		return errors.New("could not reproduce CRM readback")
	}
	activity, err := verification.Correlate(catalog, config, p.Sources, batches)
	if err != nil {
		return errors.New("could not correlate CRM tool, approval and business records")
	}
	record, err := verification.Evaluate(r.Plan, in.Change, r.Baseline, catalog, config, activity, batches)
	if err != nil || record.Validate() != nil {
		return errors.New("CRM verification requires the matching change, case and version window")
	}
	r.ReadbackInventory, r.ReadbackExposure, r.Activity, r.Verification = catalog, config, activity, record
	return nil
}

// Bind the review to content as well as run IDs. A source's event identity
// alone does not identify the bytes actually inspected by the reviewer.
func (in Input) evidenceRef(p ingest.Policy, proofs []sourceProof) (string, error) {
	return evidence.HashValue(struct {
		Policy  ingest.Policy              `json:"policy"`
		Plan    string                     `json:"plan_ref"`
		Change  verification.ChangeReceipt `json:"change"`
		Sources []sourceProof              `json:"sources"`
	}{p, in.Change.PlanRef, in.Change, proofs})
}

// Re-enter the same snapshot evaluator used by risk verify, with the full
// set of packets available at verification time. Late baseline corrections
// must not silently change the reviewed plan.
func replay(ctx context.Context, raw []byte, r *Report) error {
	in, err := decode(raw)
	if err != nil {
		return err
	}
	m, err := in.normalize()
	if err != nil {
		return err
	}
	packets, proofs := m.known(in.VerifyAt)
	baseline, err := in.assess(ctx, m.policy, packets)
	if err != nil || !reflect.DeepEqual(baseline.Plan, r.Plan) || !reflect.DeepEqual(baseline.Baseline, r.Baseline) {
		return errors.New("CRM baseline changed before verification, a new plan is required")
	}
	computed, err := verification.EvaluateSnapshot(ctx, baseline.Plan, in.Change, baseline.Baseline, in.query(in.VerifyAt), m.policy.Sources, packets)
	if err != nil || computed.Validate() != nil || !reflect.DeepEqual(computed, r.Verification) {
		return errors.New("independent CRM replay did not reproduce the verification record")
	}
	ref, err := in.evidenceRef(m.policy, proofs)
	if err != nil {
		return errors.New("could not bind CRM source evidence")
	}
	r.Review = Review{RecomputedRef: computed.ID, RecomputedEvidenceRef: ref, State: "pending", Reason: "independent_review_missing"}
	if in.Review != nil {
		r.Review.Receipt = *in.Review
		r.Review.Matched = in.Review.VerificationRef == computed.ID && in.Review.EvidenceRef == ref
	}
	return nil
}

func (r *Report) applyReview(in Input, m material) {
	v := r.Verification
	r.Decision = v.Decision
	reviewed := r.Baseline
	reviewed.Revision++
	reviewed.State = risk.StatePending
	reviewed.Verification = &risk.VerificationProgress{
		RecordRef: v.ID, PlanRef: v.Change.PlanRef, Decision: v.Decision, At: v.At, ReadbackAt: v.ReadbackAt,
	}
	switch {
	case v.Decision == "failed":
		r.Review.State, r.Review.Reason = "blocked", "verification_failed"
	case v.Decision != "ready_to_close":
		r.Review.Reason = "verification_incomplete"
	case in.Review == nil:
		r.Decision = "needs_evidence"
	default:
		state, err := risk.ReviewState(v.Decision, r.Review.ReviewerRef, v.Change.ExecutorRef)
		switch {
		case err != nil || state != risk.StateClosed || strings.EqualFold(r.Review.ReviewerRef, v.Change.ExecutorRef):
			r.Review.State, r.Review.Reason = "blocked", "reviewer_not_independent"
		case r.Review.ReviewerRef != m.policy.ReviewerFor(in.query(in.VerifyAt).Scope):
			r.Review.State, r.Review.Reason = "blocked", "reviewer_not_authorized"
		case !r.Review.Matched:
			r.Review.State, r.Review.Reason = "blocked", "review_evidence_mismatch"
		case slices.ContainsFunc(m.all, func(b batch) bool {
			return b.proof.AvailableAt.After(in.VerifyAt) && !b.proof.AvailableAt.After(in.Review.At)
		}):
			r.Review.State, r.Review.Reason = "blocked", "review_superseded"
		default:
			r.Review.State, r.Review.Reason = "accepted", "independent_replay_matched"
			reviewed.State = state
			r.CloseRecommended = true
		}
		if !r.CloseRecommended {
			r.Decision = "needs_evidence"
		}
	}
	r.Reviewed, r.Current = reviewed, reviewed
}

func (r *Report) follow(ctx context.Context, in Input, m material) error {
	all, _ := m.known(in.KnownAt)
	q := in.query(in.At)
	catalog, config, err := verification.AssessSnapshot(ctx, q, m.policy.Sources, all)
	if err != nil {
		return errors.New("unable to assess later CRM evidence")
	}
	activity, err := verification.Correlate(catalog, config, m.policy.Sources, all)
	if err != nil {
		return errors.New("unable to correlate later CRM evidence")
	}
	cases, err := risk.Reconcile(in.Scope, catalog, config, m.policy.CaseOwnerFor(q.Scope), []risk.Case{r.Reviewed})
	if err != nil {
		return errors.New("unable to reconcile later CRM evidence")
	}
	i := slices.IndexFunc(cases, func(c risk.Case) bool { return c.ID == r.Baseline.ID })
	if i < 0 {
		return errors.New("CRM case missing from follow-up")
	}
	if !reflect.DeepEqual(cases[i], r.Reviewed) {
		cases[i].Revision = r.Reviewed.Revision + 1
	}
	r.Current = cases[i]
	r.Followup = &Followup{Inventory: catalog, Exposure: config, Activity: activity, Cases: cases}
	// A historical review never approves data that arrived afterwards. Only
	// the risk kernel can reopen the same case on a fresh effective finding.
	r.CloseRecommended = false
	if r.Current.RoundNumber() > r.Reviewed.RoundNumber() {
		r.Decision = "reopened"
	} else if r.Decision == "ready_to_close" {
		r.Decision = "needs_evidence"
	}
	return nil
}
