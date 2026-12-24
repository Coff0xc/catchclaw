package rehearsal

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// Each case gets a fresh copy, including nested slices and permits.
func cloneInput(t *testing.T, raw []byte) Input {
	t.Helper()
	var in Input
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func TestStrictRehearsalEnvelope(t *testing.T) {
	raw := Sample()
	reject := func(t *testing.T, b []byte) {
		t.Helper()
		r, err := Evaluate(b)
		if err == nil || strings.Contains(err.Error(), "forbidden-value") || r.Schema != "" || len(r.Events) != 0 || r.OwnerRef != "" || r.CaseID != "" {
			t.Fatal("malformed contract exposed a report or sensitive input")
		}
	}
	for _, payload := range []string{
		`"endpoint":"forbidden-value"`, `"credentials":"forbidden-value"`, `"command":"forbidden-value"`, `"close_recommended":true`,
		`"receipt_ref":"forbidden-value"`, `"owner_ref":"forbidden-value"`, `"mode":"synthetic"`, `"Mode":"synthetic"`,
	} {
		reject(t, bytes.Replace(raw, []byte("{"), []byte("{"+payload+","), 1))
	}
	reject(t, bytes.Replace(raw, []byte(`"mode"`), []byte(`"MODE"`), 1))
	reject(t, append(bytes.Clone(raw), raw...))
	reject(t, bytes.Repeat([]byte{' '}, MaxInputBytes+1))
	reject(t, append(bytes.Clone(raw), 0xff))
	for name, modify := range map[string]func(*Input){
		"mode":                      func(i *Input) { i.Mode = "live" },
		"non-synthetic crm":         func(i *Input) { i.CRM = bytes.Replace(i.CRM, []byte(`"synthetic"`), []byte(`"live"`), 1) },
		"cross-scope":               func(i *Input) { i.TenantID = "elsewhere" },
		"time inversion":            func(i *Input) { i.KnownAt = i.At.Add(-time.Second) },
		"cutoff before crm":         func(i *Input) { i.At = i.At.Add(-2 * time.Minute) },
		"window too long":           func(i *Input) { i.KnownAt = i.At.Add(time.Hour + time.Second) },
		"too many transport events": func(i *Input) { i.Deliveries = make([]Delivery, 9) },
		"too many observations":     func(i *Input) { i.Drill.After.Checks = make([]string, 65) },
		"invalid action":            func(i *Input) { i.Deliveries[0].Kind = "forbidden-value" },
		"unknown fault":             func(i *Input) { i.Drill.Fault = "forbidden-value" },
		"ambiguous status":          func(i *Input) { i.Deliveries[0].StatusAt = i.At },
	} {
		t.Run(name, func(t *testing.T) { in := cloneInput(t, raw); modify(&in); reject(t, encode(t, in)) })
	}
}

func TestAdmissionChecksBeforeSubmission(t *testing.T) {
	raw := Sample()
	for _, tc := range []struct {
		name, reason string
		modify       func(*Input)
	}{
		{"scope", "request_mismatch", func(i *Input) { i.Request.Scope.Region = "forbidden-value" }},
		{"approval digest", "request_mismatch", func(i *Input) { i.Request.ApprovalDigest = ref("different") }},
		{"plan", "request_mismatch", func(i *Input) { i.Request.PlanRef = ref("different") }},
		{"old revision", "request_mismatch", func(i *Input) { i.Request.PreviousRevision = "r16" }},
		{"release", "targets_mismatch", func(i *Input) { i.Request.Targets[0].Release = "r99" }},
		{"wrong binding", "targets_mismatch", func(i *Input) { i.Request.Targets[0].To = "forbidden-value" }},
		{"duplicate", "targets_mismatch", func(i *Input) { i.Request.Targets[0] = i.Request.Targets[1] }},
		{"short set", "targets_mismatch", func(i *Input) { i.Request.Targets = i.Request.Targets[:1] }},
		{"grant absent", "apply_grant_missing", func(i *Input) { i.Execution = nil }},
		{"grant future", "apply_grant_missing", func(i *Input) { i.Execution.KnownAt = i.KnownAt.Add(time.Second) }},
		{"grant scope", "apply_grant_mismatch", func(i *Input) { i.Execution.Scope.Environment = "forbidden-value" }},
		{"grant object", "apply_grant_mismatch", func(i *Input) { i.Execution.ObjectRef = ref("different") }},
		{"grant authority", "apply_not_independent", func(i *Input) { i.Execution.IssuerRef = i.Execution.ApproverRef }},
		{"self approval", "apply_not_independent", func(i *Input) { i.Execution.ApproverRef = i.Execution.HolderRef }},
		{"holder", "apply_not_independent", func(i *Input) { i.Execution.HolderRef = i.Drill.Pause.HolderRef }},
		{"approval reuse", "apply_not_independent", func(i *Input) { i.Execution.GrantRef = i.Request.ApprovalRef }},
		{"expiry", "apply_lease_invalid", func(i *Input) { i.Execution.ExpiresAt = i.Execution.GrantedAt.Add(2*time.Minute + time.Millisecond) }},
		{"late authorization", "apply_lease_invalid", func(i *Input) { i.Execution.KnownAt = i.Deliveries[0].At }},
		{"revocation incomplete", "apply_revocation_invalid", func(i *Input) { i.Execution.RevokedAt = i.Deliveries[0].At }},
		{"preflight absent", "preflight_missing", func(i *Input) { i.Preflight = nil }},
		{"late preflight", "preflight_observation_stale", func(i *Input) { i.Preflight.KnownAt = i.Deliveries[0].At }},
		{"preflight issuer", "preflight_evidence_mismatch", func(i *Input) { i.Preflight.AuthorityRef = i.Execution.HolderRef }},
		{"preflight object", "preflight_evidence_mismatch", func(i *Input) { i.Preflight.ObjectRef = ref("different") }},
		{"preflight targets", "preflight_incomplete", func(i *Input) { i.Preflight.Bindings = i.Preflight.Bindings[:2] }},
		{"protected drift", "preflight_target_drift", func(i *Input) {
			for k, b := range i.Preflight.Bindings {
				if b.DeploymentID == "aftersales-01" {
					i.Preflight.Bindings[k].Binding = "forbidden-value"
				}
			}
		}},
		{"transport key", "idempotency_conflict", func(i *Input) { i.Deliveries[0].Key = ref("different") }},
		{"transport time", "delivery_time_invalid", func(i *Input) { i.Deliveries[0].At = i.Preflight.KnownAt }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := cloneInput(t, raw)
			tc.modify(&in)
			r := simulate(t, in)
			if r.ReasonCode != tc.reason || !slices.Contains([]string{"blocked", "pending"}, r.Decision) || r.Handoff.Submissions != 0 || r.Handoff.Applications != 0 || r.Handoff.ReceiptRef != "" || len(r.Handoff.AppliedTargets) != 0 || r.Drill.State != "not_started" || bytes.Contains(encode(t, r), []byte("forbidden-value")) {
				t.Fatalf("admission failed to stop or leaked rejected fields: %s / %s", r.Decision, r.ReasonCode)
			}
		})
	}
}

func TestCanonicalTargetsAndWithdrawalCutoffs(t *testing.T) {
	raw := Sample()
	baseline := evaluate(t, raw)
	modified := cloneInput(t, raw)
	slices.Reverse(modified.Request.Targets)
	slices.Reverse(modified.Preflight.Bindings)
	slices.Reverse(modified.Drill.After.Checks)
	modified.Execution.ExpiresAt = modified.Execution.GrantedAt.Add(maxLease)
	modified.Execution.RevokedAt = modified.Deliveries[0].At.Add(time.Millisecond)
	modified.Execution.RevocationKnownAt = modified.KnownAt
	modified.Drill.Pause.RevokedAt = modified.Drill.PauseAt
	modified.Drill.Pause.RevocationKnownAt = modified.KnownAt.Add(time.Millisecond)
	modified.Drill.Resume.RevokedAt = modified.Drill.ResumeAt.Add(time.Millisecond)
	modified.Drill.Resume.RevocationKnownAt = modified.KnownAt
	current := simulate(t, modified)
	if current.Decision != "passed" || current.Handoff.RequestRef != baseline.Handoff.RequestRef || current.Handoff.ReceiptRef != baseline.Handoff.ReceiptRef || current.FactsDigest == baseline.FactsDigest {
		t.Fatalf("set order or later revocation changed immutable facts: %s", current.ReasonCode)
	}
	modified.KnownAt = modified.Drill.Pause.RevocationKnownAt
	r := simulate(t, modified)
	if r.ReasonCode != "pause_grant_revoked" || !r.Drill.PausedAt.IsZero() || len(r.Drill.Probes) > 0 {
		t.Fatal("late withdrawal at cutoff not honored")
	}
}

func TestCRMReaderCannotIssueLocalAuthorityOrIndependentEvidence(t *testing.T) {
	raw := Sample()
	for _, role := range []string{"team:crm-change-leases", "reviewer:crm-recovery", "OBSERVER:crm-preflight", "observer:crm-rollback", "executor:crm-isolation"} {
		t.Run(role, func(t *testing.T) {
			in := cloneInput(t, raw)
			in.CRM = bytes.Replace(in.CRM, []byte(`"source_id":"directory"`), []byte(`"source_id":"directory","authority_ref":"`+role+`"`), 1)
			if separateSources(in.CRM) {
				t.Fatal("role alias in CRM source")
			}
			// The native CRM source registry itself forbids observer roles.
			if strings.HasPrefix(strings.ToLower(role), "observer:") {
				if _, err := Evaluate(encode(t, in)); err == nil {
					t.Fatal("CRM accepted an observer as a source")
				}
				return
			}
			r := simulate(t, in)
			if r.Decision != "blocked" || r.ReasonCode != "rehearsal_authority_conflict" || r.Handoff.Submissions != 0 {
				t.Fatalf("authority alias accepted: %s / %s", r.Decision, r.ReasonCode)
			}
		})
	}
}
