package exceptions

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var cutoff = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func subject() Subject {
	return Subject{
		Scope:  risk.Scope{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim", Connector: "external-ingress"},
		CaseID: strings.Repeat("a", 64), Round: 1, EvidenceRef: evidence.HashBytes([]byte("external-view")),
		OwnerRef: "team-risk", AssigneeRef: "local-operator", AssignmentVersion: 2, Acknowledged: true, Confirmed: true,
	}
}

func material(t *testing.T, s Subject, name string, v uint64, at time.Time) Input {
	t.Helper()
	raw, err := Scenario(name, s, v, at)
	if err != nil {
		t.Fatal(err)
	}
	var in Input
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func wire(t *testing.T, x any) []byte {
	t.Helper()
	raw, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func update(t *testing.T, l Ledger, in Input) Ledger {
	t.Helper()
	next, err := Update(l, in.Subject, wire(t, in), in.KnownAt)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	return next
}

func report(t *testing.T, l Ledger, s Subject, at time.Time) Report {
	t.Helper()
	r, err := Evaluate(l, s, at)
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != l.Version() || len(r.History) != int(r.Version) || r.Subject != s ||
		r.Schema != Schema || r.Mode != "synthetic" || r.ActionEN == "" || r.ActionZH == "" ||
		r.Active != (r.State == "active") || r.ReviewDue != (l.Version() > 0 && !r.Active) {
		t.Fatalf("invalid projection %+v", r)
	}
	return r
}

func TestSyntheticScenarios(t *testing.T) {
	s := subject()
	if r := report(t, Ledger{}, s, cutoff); r.State != "none" || !r.Eligible || r.Active || r.ReviewDue {
		t.Fatal("empty exception must leave the original case untouched")
	}
	for _, tc := range []struct{ name, kind, state, reason string }{
		{"accepted", "accepted_until", "active", "evidence_matched"},
		{"mitigated", "mitigated", "active", "evidence_matched"},
		{"false-positive", "false_positive", "active", "evidence_matched"},
		{"expired", "accepted_until", "expired", "exception_expired"},
		{"departed", "accepted_until", "needs_review", "identity_departed"},
		{"revoked", "accepted_until", "needs_review", "authority_revoked"},
		{"failed-control", "accepted_until", "needs_review", "control_failed"},
		{"expired-control", "accepted_until", "expired", "control_expired"},
		{"self-approval", "accepted_until", "blocked", "self_approval"},
		{"missing-control", "accepted_until", "needs_review", "control_missing"},
		{"missing-approval", "accepted_until", "needs_review", "approval_missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := material(t, s, tc.name, 0, cutoff)
			l := update(t, Ledger{}, in)
			r := report(t, l, s, cutoff)
			if r.State != tc.state || r.Reason != tc.reason || r.Kind != tc.kind ||
				len(r.Incidents) != 1 || r.Incidents[0] != *in.Incident || r.Incidents[0].State != "open" ||
				r.History[0] != r.Revision || !r.Eligible || r.AssigneeRef != in.Request.RequesterRef {
				t.Fatalf("unexpected exception or missing incident %+v", r)
			}
			if tc.name == "accepted" {
				raw, err := Example(s, 0, cutoff)
				if err != nil || !bytes.Equal(raw, wire(t, in)) {
					t.Fatal("example differs from the accepted fixture")
				}
			}
		})
	}
}

func TestEarliestExpiryWithFrozenClock(t *testing.T) {
	for _, tc := range []struct {
		reason string
		mutate func(*Input, time.Time)
	}{
		{"exception_expired", func(in *Input, deadline time.Time) {
			in.Request.ExpiresAt = deadline
			in.Approval.RequestDigest, _ = RequestDigest(in.Subject, in.Request)
		}},
		{"authority_expired", func(in *Input, deadline time.Time) { in.Authority.ValidUntil = deadline }},
		{"control_expired", func(in *Input, deadline time.Time) { in.Control.ExpiresAt = deadline }},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			deadline := cutoff.Add(5 * time.Minute)
			in := material(t, subject(), "accepted", 0, cutoff)
			tc.mutate(&in, deadline)
			l := update(t, Ledger{}, in)
			before := report(t, l, in.Subject, deadline.Add(-time.Nanosecond))
			if !before.Active || !before.ReviewAt.Equal(deadline) {
				t.Fatal("wrong review deadline")
			}
			for _, at := range []time.Time{deadline, deadline.Add(time.Second)} {
				after := report(t, l, in.Subject, at)
				if !after.ReviewDue || after.State != "expired" || after.Reason != tc.reason || after.History[0].State != "active" ||
					!reflect.DeepEqual(after.Incidents, before.Incidents) {
					t.Fatal("expiry hid the historical incident or changed a past decision")
				}
			}
			if r := report(t, l, in.Subject, cutoff.Add(-time.Second)); r.Active || r.Reason != "clock_before_record" {
				t.Fatal("rewound clock kept exception active")
			}
		})
	}
}

func TestCurrentBindingsAndSeparation(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		mutate       func(*Input)
	}{
		{"assignee not confirmed", "assignee_unconfirmed", func(in *Input) { in.Subject.Acknowledged = false }},
		{"risk unknown", "risk_not_confirmed", func(in *Input) { in.Subject.Confirmed = false }},
		{"wrong requester", "wrong_requester", func(in *Input) { in.Request.RequesterRef = "sim-other" }},
		{"missing registry", "authority_missing", func(in *Input) { in.Authority = nil }},
		{"identity changed", "identity_changed", func(in *Input) { in.Authority.State = "changed" }},
		{"registry does not know requester", "identity_changed", func(in *Input) { in.Authority.RequesterRef = "sim-other" }},
		{"stale authority", "authority_stale", func(in *Input) { in.Authority.ObservedAt = cutoff.Add(-time.Second) }},
		{"owner approved", "self_approval", func(in *Input) { in.Approval.ApproverRef = in.Subject.OwnerRef }},
		{"assignee alias approved", "self_approval", func(in *Input) { in.Authority.ApproverRef = strings.ToUpper(in.Subject.AssigneeRef) }},
		{"different approver", "approval_unauthorized", func(in *Input) { in.Approval.ApproverRef = "sim-other" }},
		{"grant not in force", "approval_unauthorized", func(in *Input) { in.Authority.ValidFrom = cutoff.Add(-time.Minute) }},
		{"wrong grant", "approval_unauthorized", func(in *Input) { in.Approval.GrantRef = "sim-other" }},
		{"permission cannot cover type", "approval_unauthorized", func(in *Input) { in.Authority.Permission = "approve_mitigated" }},
		{"policy changed", "approval_unauthorized", func(in *Input) { in.Authority.Revision++ }},
		{"approval before request", "approval_invalid", func(in *Input) { in.Approval.ApprovedAt = in.Request.RequestedAt.Add(-time.Second) }},
		{"denied", "approval_invalid", func(in *Input) { in.Approval.Decision = "denied" }},
		{"approval bound to another request", "approval_mismatch", func(in *Input) { in.Request.BasisRef = "sim-unrelated" }},
		{"extension without new approval", "approval_mismatch", func(in *Input) { in.Request.ExpiresAt = in.Request.ExpiresAt.Add(time.Hour) }},
		{"confused references", "approval_mismatch", func(in *Input) { in.Approval.ApprovalRef = in.Request.RequestRef }},
		{"observer is approver", "control_not_independent", func(in *Input) { in.Control.ObserverRef = in.Approval.ApproverRef }},
		{"observer is owner", "control_not_independent", func(in *Input) { in.Control.ObserverRef = in.Subject.OwnerRef }},
		{"same evidence as request", "control_not_independent", func(in *Input) { in.Control.EvidenceRef = in.Request.BasisRef }},
		{"wrong control", "control_not_independent", func(in *Input) { in.Control.ControlRef = "sim-other" }},
		{"stale control", "control_unproven", func(in *Input) { in.Control.ObservedAt = in.Request.RequestedAt.Add(-time.Second) }},
		{"unknown control", "control_unproven", func(in *Input) { in.Control.State = "unknown" }},
		{"disproof is not a safeguard", "control_unproven", func(in *Input) { in.Control.State = "disproved" }},
		{"missing disproof", "counterexample_missing", func(in *Input) {
			*in = material(t, in.Subject, "false-positive", 0, cutoff)
			in.Control.State = "effective"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := material(t, subject(), "accepted", 0, cutoff)
			tc.mutate(&in)
			if in.Subject != subject() {
				in = material(t, in.Subject, "accepted", 0, cutoff)
			}
			r := report(t, update(t, Ledger{}, in), in.Subject, cutoff)
			if r.Active || !r.ReviewDue || r.Reason != tc.reason || len(r.Incidents) != 1 {
				t.Fatalf("unexpected review reason %s", r.Reason)
			}
		})
	}
}

func TestSubjectChangesInvalidationAndScope(t *testing.T) {
	s := subject()
	in := material(t, s, "accepted", 0, cutoff)
	l := update(t, Ledger{}, in)
	for _, mutate := range []func(*Subject){
		func(s *Subject) { s.Round++ },
		func(s *Subject) { s.OwnerRef = "team-other" },
		func(s *Subject) { s.AssigneeRef = "other-operator" },
		func(s *Subject) { s.AssignmentVersion++ },
		func(s *Subject) { s.Acknowledged = false },
		func(s *Subject) { s.Confirmed = false },
		func(s *Subject) { s.EvidenceRef = evidence.HashBytes([]byte("changed")) },
	} {
		changed := s
		mutate(&changed)
		now := cutoff.Add(time.Minute)
		r := report(t, l, changed, now)
		if r.Active || r.Reason != "case_changed" || r.Incidents[0].State != "open" {
			t.Fatal("scope change retained exception or hid an incident")
		}
		if _, err := Update(l, changed, wire(t, in), now); !errors.Is(err, ErrConflict) {
			t.Fatal("stale subject accepted")
		}
	}
	for _, mutate := range []func(*Subject){
		func(s *Subject) { s.Scope.TenantID = "other" },
		func(s *Subject) { s.Scope.Region = "other" },
		func(s *Subject) { s.Scope.Environment = "other" },
		func(s *Subject) { s.Scope.Connector = "other" },
		func(s *Subject) { s.CaseID = strings.Repeat("b", 64) },
	} {
		changed := s
		mutate(&changed)
		if r, err := Evaluate(l, changed, cutoff); !errors.Is(err, ErrConflict) || len(r.Incidents) > 0 {
			t.Fatal("foreign incident surfaced")
		}
	}
}
