package crmreview

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// The top-level gate may change the current recommendation and guidance.
// It must not rewrite any native object, business review, summary or history.
func requireSameEvidence(t *testing.T, got, want Report) {
	t.Helper()
	got.Approval, got.Decision, got.CloseRecommended = want.Approval, want.Decision, want.CloseRecommended
	got.ActionEN, got.ActionZH = want.ActionEN, want.ActionZH
	if got.Verification.Validate() != nil || !bytes.Equal(encode(t, got), encode(t, want)) {
		t.Fatal("approval status changed the original evidence")
	}
}

func TestChangeApprovalScenarios(t *testing.T) {
	original := scenarioReport(t, "recovery")
	if original.Approval.State != "accepted" || original.Approval.Reason != "approval_verified" ||
		original.Approval.Receipt == nil || original.Approval.Authority == nil || !original.CloseRecommended {
		t.Fatal("complete synthetic approval missing")
	}
	for _, tc := range []struct{ name, state, reason string }{
		{"missing_approval", "pending", "approval_missing"},
		{"wrong_plan", "blocked", "approval_plan_mismatch"},
		{"revoked_authority", "blocked", "approval_authority_revoked"},
		{"self_approval", "blocked", "approval_not_independent"},
		{"late_approval", "blocked", "approval_not_before_execution"},
		{"withdrawn_approval", "blocked", "approval_withdrawn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scenarioReport(t, tc.name)
			if r.Decision != "needs_evidence" || r.CloseRecommended || r.Review.State != "accepted" ||
				r.Verification.Decision != "ready_to_close" || r.Approval.State != tc.state || r.Approval.Reason != tc.reason ||
				!strings.Contains(r.ActionEN, "pre-change approval") || !strings.Contains(r.ActionZH, "独立批准") {
				t.Fatalf("decision %s approval %+v review %s", r.Decision, r.Approval, r.Review.State)
			}
			requireSameEvidence(t, r, original)
		})
	}
}

func TestLegacyCRMAndRevokedApprovalPreserveHistory(t *testing.T) {
	for _, name := range []string{"recovery", "partial_fix", "business_regression", "self_review", "missing_evidence", "version_mismatch", "recurrence"} {
		t.Run(name, func(t *testing.T) {
			original := scenarioReport(t, name)
			decision := original.Decision
			if name == "recovery" {
				decision = "needs_evidence"
			}
			in := mustInput(t, name)
			in.ApprovalAuthority.RevokedAt = in.At
			revoked := calculate(t, in)
			if revoked.Approval.Reason != "approval_authority_revoked" || revoked.Decision != decision || revoked.CloseRecommended {
				t.Fatalf("revocation hid a confirmed result %s", revoked.Decision)
			}
			requireSameEvidence(t, revoked, original)

			// The original v1 input and a restored record lack both new members.
			in.ApprovalAuthority, in.ChangeApproval = nil, nil
			raw := encode(t, in)
			if bytes.Contains(raw, []byte("approval_authority")) || bytes.Contains(raw, []byte("change_approval")) {
				t.Fatal("legacy fixture contains new approval evidence")
			}
			r, err := Evaluate(raw)
			if err != nil {
				t.Fatal(err)
			}
			if r.Approval.State != "pending" || r.Approval.Reason != "approval_missing" || r.Decision != decision || r.CloseRecommended {
				t.Fatalf("legacy evidence gave decision %s approval %+v", r.Decision, r.Approval)
			}
			requireSameEvidence(t, r, original)
			var restored Report
			if err := json.Unmarshal(encode(t, r), &restored); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(encode(t, restored), encode(t, r)) {
				t.Fatal("standalone report lost information on round trip")
			}
			if name == "recurrence" && (r.Current.RoundNumber() != 2 || r.Current.ID != r.Baseline.ID ||
				r.Reviewed.Verification == nil || r.Reviewed.Verification.RecordRef != r.Verification.ID) {
				t.Fatal("missing authority erased the earlier verification or reopened the wrong case")
			}
		})
	}
}

func TestChangeApprovalAloneCannotClose(t *testing.T) {
	for _, name := range []string{"recovery", "partial_fix", "business_regression", "self_review", "missing_evidence", "recurrence"} {
		t.Run(name, func(t *testing.T) {
			in := mustInput(t, name)
			if name == "recovery" {
				in.Review = nil
			}
			r := calculate(t, in)
			if r.Approval.State != "accepted" || r.CloseRecommended || r.Decision == "ready_to_close" {
				t.Fatalf("approval alone produced %s, %s", r.Approval.State, r.Decision)
			}
		})
	}
}

func TestApprovalProofBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, state, reason string
		mutate              func(*Input)
	}{
		{"missing registry", "pending", "authority_missing", func(in *Input) { in.ApprovalAuthority = nil }},
		{"foreign authority", "blocked", "scope_mismatch", func(in *Input) { in.ApprovalAuthority.Scope.Region = "other" }},
		{"foreign decision", "blocked", "scope_mismatch", func(in *Input) { in.ChangeApproval.Scope.TenantID = "other" }},
		{"other connector", "blocked", "scope_mismatch", func(in *Input) { in.ChangeApproval.Scope.Connector = "other" }},
		{"future registry", "pending", "not_visible", func(in *Input) { in.ApprovalAuthority.KnownAt = in.KnownAt.Add(time.Second) }},
		{"future decision", "pending", "not_visible", func(in *Input) { in.ChangeApproval.KnownAt = in.KnownAt.Add(time.Second) }},
		{"future observation", "pending", "not_visible", func(in *Input) { in.ChangeApproval.ObservedAt = in.At.Add(time.Second) }},
		{"known before observation", "pending", "not_visible", func(in *Input) { in.ApprovalAuthority.KnownAt = in.At.Add(-time.Second) }},
		{"future withdrawal", "pending", "not_visible", func(in *Input) { in.ChangeApproval.WithdrawnAt = in.At.Add(time.Second) }},
		{"future revocation", "pending", "not_visible", func(in *Input) { in.ApprovalAuthority.RevokedAt = in.At.Add(time.Second) }},
		{"stale registry", "pending", "stale", func(in *Input) { in.ApprovalAuthority.ObservedAt = in.At.Add(-time.Second) }},
		{"stale decision", "pending", "stale", func(in *Input) { in.ChangeApproval.ObservedAt = in.At.Add(-time.Second) }},
		{"late withdrawal", "blocked", "withdrawn", func(in *Input) { in.ChangeApproval.WithdrawnAt = in.At }},
		{"executor case alias", "blocked", "not_independent", func(in *Input) { in.ChangeApproval.ApproverRef = "executor:CRM-CHANGE" }},
		{"reviewer approved", "blocked", "not_independent", func(in *Input) {
			in.ChangeApproval.ApproverRef, in.ApprovalAuthority.ApproverRef = in.Review.ReviewerRef, in.Review.ReviewerRef
		}},
		{"registry uses executor", "blocked", "not_independent", func(in *Input) { in.ApprovalAuthority.AuthorityRef = in.Change.ExecutorRef }},
		{"operation approval source", "blocked", "source_mismatch", func(in *Input) { in.ChangeApproval.SourceID = "approvals" }},
		{"registry reused as decision", "blocked", "source_mismatch", func(in *Input) { in.ChangeApproval.AuthorityRef = in.ApprovalAuthority.AuthorityRef }},
		{"unknown registry", "blocked", "source_mismatch", func(in *Input) { in.ApprovalAuthority.SourceID = "other" }},
		{"decision uses execution schema", "blocked", "source_mismatch", func(in *Input) { in.ChangeApproval.Schema = "catchclaw.change-receipt/v1" }},
		{"grant mismatch", "blocked", "not_authorized", func(in *Input) { in.ApprovalAuthority.GrantRef = "other-grant" }},
		{"policy mismatch", "blocked", "not_authorized", func(in *Input) { in.ChangeApproval.PolicyRevision = "old" }},
		{"different permission", "blocked", "not_authorized", func(in *Input) { in.ApprovalAuthority.Permission = "read" }},
		{"different review role", "blocked", "not_authorized", func(in *Input) { in.ApprovalAuthority.ReviewRole = "team:other" }},
		{"different approver", "blocked", "not_authorized", func(in *Input) { in.ChangeApproval.ApproverRef = "reviewer:other" }},
		{"unregistered identity", "blocked", "not_authorized", func(in *Input) {
			in.ChangeApproval.ApproverRef, in.ApprovalAuthority.ApproverRef = "reviewer:other", "reviewer:other"
		}},
		{"denied", "blocked", "not_granted", func(in *Input) { in.ChangeApproval.Decision = "denied" }},
		{"executor receipt as approval", "blocked", "not_granted", func(in *Input) { in.ChangeApproval.ApprovalRef = in.Change.ChangeID }},
		{"case mismatch", "blocked", "plan_mismatch", func(in *Input) { in.ChangeApproval.CaseRef = in.Change.PlanRef }},
		{"strategy mismatch", "blocked", "plan_mismatch", func(in *Input) { in.ChangeApproval.Strategy = "tighten_shared_binding" }},
		{"executor mismatch", "blocked", "change_mismatch", func(in *Input) { in.ChangeApproval.ExecutorRef = "executor:different" }},
		{"change mismatch", "blocked", "change_mismatch", func(in *Input) { in.ChangeApproval.ChangeID = "different" }},
		{"previous revision mismatch", "blocked", "revision_mismatch", func(in *Input) { in.ChangeApproval.PreviousRevision = "r16" }},
		{"effective revision mismatch", "blocked", "revision_mismatch", func(in *Input) { in.ChangeApproval.EffectiveRevision = "r19" }},
		{"not yet authorized", "blocked", "window_invalid", func(in *Input) { in.ApprovalAuthority.ValidFrom = in.ChangeApproval.ApprovedAt.Add(time.Second) }},
		{"expired grant", "blocked", "window_invalid", func(in *Input) { in.ApprovalAuthority.ValidUntil = in.KnownAt }},
		{"expired approval", "blocked", "window_invalid", func(in *Input) { in.ChangeApproval.ExpiresAt = in.KnownAt }},
		{"approval outlives grant", "blocked", "window_invalid", func(in *Input) { in.ApprovalAuthority.ValidUntil = in.ChangeApproval.ExpiresAt.Add(-time.Second) }},
		{"approval outlives plan", "blocked", "window_invalid", func(in *Input) { in.ChangeApproval.ExpiresAt = in.Template.ReviewExpiresAt.Add(time.Second) }},
		{"approval at plan creation", "blocked", "not_before_execution", func(in *Input) { in.ChangeApproval.ApprovedAt = in.BaselineAt }},
		{"available at execution", "blocked", "not_before_execution", func(in *Input) { in.ChangeApproval.AvailableAt = in.Change.ExecutedAt }},
		{"available before decision", "blocked", "not_before_execution", func(in *Input) { in.ChangeApproval.AvailableAt = in.ChangeApproval.ApprovedAt.Add(-time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := mustInput(t, "recovery")
			tc.mutate(&in)
			r := calculate(t, in)
			if r.Approval.State != tc.state || r.Approval.Reason != "approval_"+tc.reason ||
				r.CloseRecommended || r.Decision != "needs_evidence" || r.Review.State != "accepted" || r.Verification.Validate() != nil {
				t.Fatalf("decision %s, reason %s, state %s", r.Decision, r.Approval.Reason, r.Approval.State)
			}
			if (tc.reason == "not_visible" || tc.reason == "scope_mismatch") && (r.Approval.Receipt != nil || r.Approval.Authority != nil) {
				t.Fatal("inapplicable identity included")
			}
		})
	}
}

func TestScopedBindings(t *testing.T) {
	in := mustInput(t, "recovery")
	slices.Reverse(in.ApprovalAuthority.Targets)
	slices.Reverse(in.ChangeApproval.Bindings)
	if r := calculate(t, in); !r.CloseRecommended || r.Approval.State != "accepted" {
		t.Fatal("order changed the approved scope")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*ApprovalAuthority, *ChangeApproval)
	}{
		{"duplicates in grant", func(a *ApprovalAuthority, c *ChangeApproval) { a.Targets[0] = a.Targets[1] }},
		{"grant omits a deployment", func(a *ApprovalAuthority, c *ChangeApproval) { a.Targets = a.Targets[:1] }},
		{"extra grant", func(a *ApprovalAuthority, c *ChangeApproval) { a.Targets = append(a.Targets, a.Targets[0]) }},
		{"wrong granted release", func(a *ApprovalAuthority, c *ChangeApproval) { a.Targets[1].Release = "r16" }},
		{"duplicate approved targets", func(a *ApprovalAuthority, c *ChangeApproval) { c.Bindings[1] = c.Bindings[0] }},
		{"wrong approved release", func(a *ApprovalAuthority, c *ChangeApproval) { c.Bindings[0].Release = "r18" }},
		{"approved protected target", func(a *ApprovalAuthority, c *ChangeApproval) { c.Bindings[0].DeploymentID = "aftersales-01" }},
		{"omitted target", func(a *ApprovalAuthority, c *ChangeApproval) { c.Bindings = c.Bindings[:1] }},
		{"extra protected target", func(a *ApprovalAuthority, c *ChangeApproval) {
			b := c.Bindings[0]
			b.DeploymentID = "aftersales-01"
			c.Bindings = append(c.Bindings, b)
		}},
		{"reversed direction", func(a *ApprovalAuthority, c *ChangeApproval) {
			b := &c.Bindings[0]
			b.To, b.From = b.From, b.To
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := mustInput(t, "recovery")
			tc.mutate(in.ApprovalAuthority, in.ChangeApproval)
			r := calculate(t, in)
			if r.Approval.State != "blocked" || r.Approval.Reason != "approval_binding_mismatch" || r.CloseRecommended {
				t.Fatalf("unexpected binding decision %+v", r.Approval)
			}
		})
	}
}
