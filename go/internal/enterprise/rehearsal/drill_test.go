package rehearsal

import (
	"slices"
	"testing"
	"time"
)

func TestDrillNeedsIndependentTransitionAndCompleteFreshProbes(t *testing.T) {
	raw := Sample()
	for _, tc := range []struct {
		name, state, reason string
		modify              func(*Schedule)
	}{
		{"outside scope", "blocked", "capability_mismatch", func(s *Schedule) { s.Exercise.Scope.TenantID = "other" }},
		{"different deployment", "blocked", "capability_mismatch", func(s *Schedule) { s.Exercise.Capability.DeploymentID = "support-01" }},
		{"different operation", "blocked", "capability_mismatch", func(s *Schedule) { s.Exercise.Capability.Operation = "read" }},
		{"wrong release", "blocked", "capability_mismatch", func(s *Schedule) { s.Exercise.Capability.Release = "r99" }},
		{"wrong proof", "blocked", "capability_mismatch", func(s *Schedule) { s.Exercise.VerificationRef = ref("other") }},
		{"wrong revision", "blocked", "capability_mismatch", func(s *Schedule) { s.Exercise.Revision = "r17" }},
		{"future pause", "pending", "pause_not_visible", func(s *Schedule) { s.PauseAt = s.ResumeAt.Add(time.Minute) }},
		{"missing pause authority", "pending", "pause_grant_missing", func(s *Schedule) { s.Pause = nil }},
		{"late pause authority", "blocked", "pause_lease_invalid", func(s *Schedule) { s.Pause.KnownAt = s.PauseAt }},
		{"pause using apply grant", "blocked", "pause_not_independent", func(s *Schedule) { s.Pause.GrantRef = "demo-apply-grant" }},
		{"pause self evidence", "blocked", "availability_evidence_mismatch", func(s *Schedule) { s.During.AuthorityRef = s.Pause.HolderRef }},
		{"pause missing observation", "pending", "paused_probes_missing", func(s *Schedule) { s.During = nil }},
		{"probe duplicated", "blocked", "probe_identity_mismatch", func(s *Schedule) { s.During.Checks[0] = s.During.Checks[1] }},
		{"extra probe", "blocked", "probe_identity_mismatch", func(s *Schedule) { s.During.Checks = append(s.During.Checks, "demo-other") }},
		{"early recovery approval", "blocked", "resume_lease_invalid", func(s *Schedule) { s.Resume.GrantedAt = s.During.KnownAt }},
		{"expired recovery", "blocked", "resume_lease_invalid", func(s *Schedule) { s.Resume.ExpiresAt = s.ResumeAt }},
		{"wrong recovery scope", "blocked", "resume_grant_mismatch", func(s *Schedule) { s.Resume.Scope.Region = "other" }},
		{"wrong recovery object", "blocked", "resume_grant_mismatch", func(s *Schedule) { s.Resume.ObjectRef = s.Pause.ObjectRef }},
		{"same approver", "blocked", "resume_not_independent", func(s *Schedule) { s.Resume.ApproverRef = s.Pause.ApproverRef }},
		{"same grant", "blocked", "resume_not_independent", func(s *Schedule) { s.Resume.GrantRef = s.Pause.GrantRef }},
		{"revoked recovery", "blocked", "resume_grant_revoked", func(s *Schedule) { s.Resume.RevokedAt = s.ResumeAt; s.Resume.RevocationKnownAt = s.After.KnownAt }},
		{"later revision", "blocked", "availability_revision_drift", func(s *Schedule) { s.After.Revision = "r19" }},
		{"earlier observation", "blocked", "availability_observation_stale", func(s *Schedule) { s.After.At = s.ResumeAt }},
		{"reused evidence", "blocked", "availability_evidence_mismatch", func(s *Schedule) { s.After.EvidenceRef = s.During.EvidenceRef }},
		{"future observation", "pending", "availability_evidence_missing", func(s *Schedule) { s.After.KnownAt = s.After.KnownAt.Add(time.Minute) }},
		{"incomplete recovery", "pending", "restored_probes_incomplete", func(s *Schedule) { s.After.Checks = s.After.Checks[:11] }},
		{"still interrupted", "failed", "restored_probe_failed", func(s *Schedule) { s.Fault = "resume_failed" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := cloneInput(t, raw)
			tc.modify(&in.Drill)
			r := simulate(t, in)
			if r.Handoff.State != "applied" || r.Decision != tc.state || r.Drill.ReasonCode != tc.reason || r.Drill.RecoveryMS != nil || !r.Drill.RestoredAt.IsZero() || r.CloseRecommended {
				t.Fatalf("unproven recovery: %s / %s", r.Decision, r.Drill.ReasonCode)
			}
		})
	}
}

func TestFailedControlOutweighsMissingProbe(t *testing.T) {
	// A missing unrelated read cannot suppress a demonstrable failure.
	in := bundle(t, "leak")
	good := simulate(t, bundle(t, "default"))
	read := slices.IndexFunc(good.Drill.Probes, func(v Probe) bool { return v.Operation == "read" })
	if read < 0 || read >= len(in.Drill.During.Checks) {
		t.Fatal("expected a control read")
	}
	in.Drill.During.Checks = slices.Delete(in.Drill.During.Checks, read, read+1)
	r := simulate(t, in)
	if r.Decision != "failed" || r.ReasonCode != "paused_probe_failed" || r.Drill.Isolated || r.Drill.Unaffected || !r.Drill.ResumeAt.IsZero() || r.Drill.RecoveryMS != nil {
		t.Fatal("a missing control hid failed isolation or allowed recovery")
	}
}
