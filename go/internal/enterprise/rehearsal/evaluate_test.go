package rehearsal

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func bundle(t *testing.T, name string) Input {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	var v Input
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}
func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func evaluate(t *testing.T, raw []byte) Report {
	t.Helper()
	r, err := Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func simulate(t *testing.T, in Input) Report {
	t.Helper()
	return evaluate(t, encode(t, in))
}
func TestScenarioMatrix(t *testing.T) {
	for _, tc := range []struct{ name, state, reason string }{
		{"default", "passed", "recovery_verified"}, {"recovered", "passed", "recovery_verified"},
		{"lost-receipt", "passed", "recovery_verified"}, {"duplicate", "passed", "recovery_verified"}, {"restart", "passed", "recovery_verified"},
		{"interrupted", "pending", "status_required"}, {"unknown", "pending", "status_unknown"}, {"conflict", "blocked", "idempotency_conflict"},
		{"drift", "blocked", "preflight_revision_drift"}, {"expired", "blocked", "apply_lease_invalid"}, {"revoked", "blocked", "apply_grant_revoked"},
		{"out-of-scope", "blocked", "targets_mismatch"}, {"partial", "failed", "partial_change_stopped"},
		{"compensate", "compensated", "previous_bindings_restored"}, {"compensation-drift", "blocked", "compensation_revision_drift"},
		{"paused", "pending", "pause_observed"}, {"no-resume", "pending", "resume_grant_missing"}, {"self-resume", "blocked", "resume_not_independent"},
		{"collateral", "failed", "paused_probe_failed"}, {"leak", "failed", "paused_probe_failed"},
		{"missing-probe", "pending", "paused_probes_incomplete"}, {"unverified-resume", "pending", "restored_probes_missing"},
		{"no-effect", "failed", "restored_probe_failed"}, {"self-approval", "blocked", "approval_not_independent"},
		{"missing-approval", "pending", "approval_missing"}, {"missing-evidence", "pending", "crm_evidence_required"},
		{"recurrence", "blocked", "crm_review_superseded"}, {"wrong-plan", "blocked", "approval_plan_mismatch"},
		{"late-approval", "blocked", "approval_not_before_execution"}, {"business-regression", "failed", "crm_verification_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := bundle(t, tc.name)
			got := simulate(t, in)
			if got.Decision != tc.state || got.ReasonCode != tc.reason {
				t.Fatalf("got %s / %s, expected %s / %s", got.Decision, got.ReasonCode, tc.state, tc.reason)
			}
			crm, err := crmreview.Evaluate(in.CRM)
			if err != nil {
				t.Fatal(err)
			}
			if got.Schema != ReportSchema || got.Mode != "synthetic" || !got.ReadOnly || got.Scope != crm.Plan.Scope || got.OwnerRef != crm.Baseline.OwnerRef ||
				got.CaseID != crm.Baseline.ID || got.PlanRef != crm.Plan.ID || got.CRMDecision != crm.Decision || got.CRMCaseState != crm.Current.State ||
				got.VerificationRef != crm.Verification.ID || got.CloseRecommended || !evidence.IsHash(got.FactsDigest) || got.SummaryZH == "" || got.SummaryEN == "" || got.ActionZH == "" || got.ActionEN == "" {
				t.Fatal("the simulation crossed an authority boundary or changed native CRM evidence")
			}
			last := crm.Baseline.OpenedAt
			for _, event := range got.Events {
				if event.At.Before(last) || event.At.After(in.At) || event.EvidenceRef == "" {
					t.Fatalf("unbound timeline event %+v", event)
				}
				last = event.At
			}
			if got.Handoff.Submissions > 1 || got.Handoff.Applications > 1 || got.Handoff.Compensations > 1 {
				t.Fatal("repeated an operation")
			}
			if tc.state != "passed" && (got.Drill.RecoveryMS != nil || !got.Drill.RestoredAt.IsZero()) {
				t.Fatal("unproven recovery")
			}
		})
	}
}

func TestDefaultUsesActualCRMConstraints(t *testing.T) {
	raw := Sample()
	got := evaluate(t, raw)
	other := evaluate(t, Sample())
	if !bytes.Equal(encode(t, got), encode(t, other)) || got.FactsDigest != other.FactsDigest {
		t.Fatal("nondeterministic replay")
	}
	original := bytes.Clone(raw)
	raw[0] ^= 1
	if !bytes.Equal(Sample(), original) {
		t.Fatal("caller mutated the built-in sample")
	}
	h, d := got.Handoff, got.Drill
	if h.State != "applied" || h.Submissions != 1 || h.Applications != 1 || h.Duplicates != 0 || h.StatusQueries != 0 || !evidence.IsHash(h.ReceiptRef) ||
		h.PreviousRevision != "r17" || h.EffectiveRevision != "r18" || len(h.Targets) != 2 || h.Targets[0].DeploymentID != "analytics-01" || h.Targets[1].DeploymentID != "support-01" {
		t.Fatalf("unexpected handoff %+v", h)
	}
	if d.State != "recovered" || !d.Isolated || !d.Unaffected || d.PauseApprovalRef == d.ResumeApprovalRef || d.DeploymentID != "aftersales-01" ||
		d.Operation != "update" || d.RecoveryMS == nil || *d.RecoveryMS != 62000 || d.RestoredAt.Sub(d.ResumeAt).Milliseconds() != 2000 || len(d.Probes) != 24 {
		t.Fatalf("unexpected recovery %+v", d)
	}
	reads, updates, denied := 0, 0, 0
	seen := map[string]bool{}
	for _, p := range d.Probes {
		if p.State != "passed" || p.Observed != p.Expected || !evidence.IsHash(p.EvidenceRef) || seen[p.EvidenceRef] {
			t.Fatal("probe evidence or result mismatch")
		}
		seen[p.EvidenceRef] = true
		switch {
		case p.Operation == "read":
			if p.Observed != "allow" || p.BusinessState != "completed_read" {
				t.Fatal("read path interrupted")
			}
			reads++
		case p.Observed == "allow":
			if p.DeploymentID != d.DeploymentID || p.Phase != "restored" || p.Approval != "valid" || p.BusinessState != "committed" {
				t.Fatal("wrong permission restored")
			}
			updates++
		default:
			if p.ToolDecision != "denied" || p.BusinessState != "no_effect" {
				t.Fatal("a denied attempt caused a change")
			}
			denied++
		}
	}
	if reads != 6 || updates != 1 || denied != 17 {
		t.Fatalf("unexpected probes: %d reads, %d updates, %d denied", reads, updates, denied)
	}
	if _, err := Scenario("unregistered"); err == nil {
		t.Fatal("accepted unknown scenario")
	}
}

func TestDeliveryReplayNeverSubmitsTwice(t *testing.T) {
	success := simulate(t, bundle(t, "default"))
	for _, name := range []string{"lost-receipt", "duplicate", "restart", "unknown", "interrupted", "conflict"} {
		r := simulate(t, bundle(t, name))
		h := r.Handoff
		if h.Submissions != 1 || h.Applications != 1 || h.Compensations != 0 {
			t.Fatalf("incorrect operation count %s", name)
		}
		if slices.Contains([]string{"lost-receipt", "unknown", "restart"}, name) != (h.StatusQueries == 1) {
			t.Fatalf("status check mismatch %s", name)
		}
		if slices.Contains([]string{"duplicate", "restart"}, name) != (h.Duplicates == 1) {
			t.Fatalf("redelivery mismatch %s", name)
		}
		if r.Decision == "passed" {
			if h.ReceiptRef != success.Handoff.ReceiptRef {
				t.Fatal("the original receipt changed on redelivery")
			}
		} else if h.ReceiptRef != "" || r.Drill.State != "not_started" {
			t.Fatal("unconfirmed operation promoted to success")
		}
	}
}
