package crmreview

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

func scenarioReport(t *testing.T, name string) Report {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustInput(t *testing.T, name string) Input {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	in, err := decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func calculate(t *testing.T, in Input) Report {
	t.Helper()
	r, err := Evaluate(encode(t, in))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSevenScenarios(t *testing.T) {
	baseline := scenarioReport(t, "recovery")
	for _, tc := range []struct {
		name, decision, review, current string
		readback, positive, negative    int
	}{
		{"recovery", "ready_to_close", "accepted", risk.StateClosed, 3, 4, 8},
		{"partial_fix", "failed", "blocked", risk.StatePending, 2, 4, 8},
		{"business_regression", "failed", "blocked", risk.StatePending, 3, 3, 8},
		{"missing_evidence", "needs_evidence", "pending", risk.StatePending, 3, 0, 0},
		{"self_review", "needs_evidence", "blocked", risk.StatePending, 3, 4, 8},
		{"version_mismatch", "needs_evidence", "pending", risk.StatePending, 0, 0, 0},
		{"recurrence", "reopened", "accepted", risk.StateOpen, 3, 4, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scenarioReport(t, tc.name)
			if r.Schema != Schema || !r.ReadOnly || r.Mode != "synthetic" || r.TenantID != "demo-eu" || r.Region != "eu-demo" || r.Environment != "prod-sim" || r.Connector != "crm-shared" ||
				r.At.IsZero() || r.KnownAt.Before(r.At) || r.Baseline.ID != baseline.Baseline.ID || r.Current.ID != r.Baseline.ID || !reflect.DeepEqual(r.Plan, baseline.Plan) ||
				r.Decision != tc.decision || r.CloseRecommended != (tc.name == "recovery") || r.Review.State != tc.review || r.Current.State != tc.current {
				t.Fatalf("unexpected decision %s, review %+v, case %s", r.Decision, r.Review, r.Current.State)
			}
			s := r.Summary
			if len(r.Checks) != 12 || s.Positive.Total != 4 || s.Negative.Total != 8 || s.Readback.Total != 3 ||
				s.Readback.Passed != tc.readback || s.Positive.Passed != tc.positive || s.Negative.Passed != tc.negative ||
				!slices.Equal(s.Affected, []string{"analytics-01", "support-01"}) || !slices.Equal(s.Protected, []string{"aftersales-01"}) ||
				len(s.Changes) != 2 || s.SharedStatus != "blocked_by_regression" || len(r.Inventory.Deployments) != 3 || len(r.Exposure.Decisions) != 6 {
				t.Fatalf("unexpected projection %+v", s)
			}
			for _, ch := range s.Changes {
				if ch.From != "crm:shared-update" || ch.To != "crm:read-only" || !slices.Contains(s.Affected, ch.DeploymentID) {
					t.Fatal("unrelated binding change")
				}
			}
			if r.ActionEN == "" || r.ActionZH == "" || !strings.Contains(r.SummaryZH, "未执行") || !strings.Contains(r.SummaryEN, "No change was applied") {
				t.Fatal("missing bilingual read-only guidance")
			}
			if r.Review.RecomputedRef != r.Verification.ID || r.Verification.Validate() != nil {
				t.Fatal("native record altered")
			}
			for i, check := range r.Checks {
				if !reflect.DeepEqual(check.ProbeCheck, r.Verification.Probes[i]) || (check.State == "passed" && (len(check.Evidence) < 2 || check.ToolDecision == "" || check.BusinessState == "")) {
					t.Fatal("probe evidence lost")
				}
			}
			switch tc.name {
			case "recovery":
				if !r.Review.Matched || s.CurrentRevision != "r18" || r.Current.Verification.RecordRef != r.Verification.ID || r.Followup != nil {
					t.Fatal("missing independent evidence")
				}
			case "recurrence":
				if r.Followup == nil || r.Current.RoundNumber() != 2 || r.Current.Verification != nil || !reflect.DeepEqual(r.Reviewed, baseline.Current) ||
					!reflect.DeepEqual(r.Verification, baseline.Verification) || s.ObservedRevision != "r18" || s.CurrentRevision != "r19" || len(r.Current.Affected) != 1 || r.Current.Affected[0].DeploymentID != "analytics-01" {
					t.Fatal("reopening lost history or attribution")
				}
			case "partial_fix":
				if s.Readback.Failed != 1 {
					t.Fatal("incomplete fix concealed")
				}
			case "business_regression":
				if s.Positive.Failed != 1 || !slices.ContainsFunc(r.Checks, func(c Check) bool {
					return c.DeploymentID == "aftersales-01" && c.ToolDecision == "allowed" && c.BusinessState == "no_effect" && c.State == "failed"
				}) {
					t.Fatal("business outcome ignored")
				}
			case "self_review":
				if r.Verification.Decision != "ready_to_close" || r.Review.Reason != "reviewer_not_independent" {
					t.Fatal("review decision overwrote native evidence")
				}
			case "version_mismatch":
				if s.ExpectedRevision != "r99" || s.ObservedRevision != "r18" || r.Verification.Readback[0].Reason != "effective_revision_mismatch" {
					t.Fatal("revision mismatch hidden")
				}
			case "missing_evidence":
				if s.Positive.Pending+s.Negative.Pending != 12 || r.Verification.Probes[0].Reason != "probe_business_outcome_missing" {
					t.Fatal("missing independent results treated as evidence")
				}
			}
			t.Logf("%s, readback %d/3, positive %d/4, negative %d/8, %s, round %d", r.Decision, s.Readback.Passed, s.Positive.Passed, s.Negative.Passed, r.Review.State, r.Current.RoundNumber())
		})
	}
}

func TestReorderedAndRepeatedData(t *testing.T) {
	first := scenarioReport(t, "recurrence")
	phases := map[string]int{}
	for _, source := range first.Sources {
		phases[source.Phase]++
		if source.RunID == "" || source.Digest == "" || source.EndedAt.After(source.AvailableAt) {
			t.Fatal("unbound or inconsistent source evidence")
		}
	}
	if !reflect.DeepEqual(phases, map[string]int{"baseline": 3, "verification": 6, "followup": 1}) {
		t.Fatal(phases)
	}
	in := mustInput(t, "recurrence")
	slices.Reverse(in.Exports)
	in.Exports = append(in.Exports, in.Exports[0], in.Exports[4])
	if !reflect.DeepEqual(first, calculate(t, in)) {
		t.Fatal("reordering or repeated deliveries changed the report")
	}
	raw := Sample()
	raw[0] = '!'
	if bytes.Equal(raw, Sample()) {
		t.Fatal("sample shared mutable storage")
	}
	if _, err := Scenario("../customer.json"); err == nil {
		t.Fatal("a scenario path was accepted")
	}
}

func TestReviewAlsoBindsSourceContent(t *testing.T) {
	in := mustInput(t, "recovery")
	// A cursor change preserves the native verification identity. The source
	// contents have changed and the earlier receipt must no longer authorize it.
	in.Exports[0].Document = bytes.ReplaceAll(in.Exports[0].Document, []byte(`"cursor":"r17"`), []byte(`"cursor":"other-cursor"`))
	r := calculate(t, in)
	if r.Verification.ID != in.Review.VerificationRef || r.Review.Matched || r.CloseRecommended ||
		r.Review.RecomputedEvidenceRef == in.Review.EvidenceRef || r.Review.Reason != "review_evidence_mismatch" {
		t.Fatal("receipt did not bind the exact source contents")
	}
}

func TestSeparateSummaryAndNativeObjects(t *testing.T) {
	r := scenarioReport(t, "recovery")
	r.Checks[0].Evidence[0] = "altered"
	r.Summary.Changes[0].To = "altered"
	if r.Verification.Validate() != nil || slices.ContainsFunc(r.Plan.Alternatives, func(a remediation.Alternative) bool {
		return len(a.BindingChanges) > 0 && a.BindingChanges[0].To == "altered"
	}) {
		t.Fatal("presentation fields mutated the native evidence")
	}
}

func TestReviewBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Input)
		reason string
	}{
		{"missing", func(in *Input) { in.Review = nil }, "independent_review_missing"},
		{"another reviewer", func(in *Input) { in.Review.ReviewerRef = "reviewer:another" }, "reviewer_not_authorized"},
		{"wrong record", func(in *Input) { in.Review.VerificationRef = in.Change.PlanRef }, "review_evidence_mismatch"},
		{"wrong evidence", func(in *Input) { in.Review.EvidenceRef = in.Change.PlanRef }, "review_evidence_mismatch"},
		{"different arrival time", func(in *Input) { in.Exports[1].AvailableAt = in.Exports[1].AvailableAt.Add(time.Second) }, "review_evidence_mismatch"},
		{"expired window", func(in *Input) { in.At = in.Template.ReviewExpiresAt; in.KnownAt = in.At }, "independent_replay_matched"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := mustInput(t, "recovery")
			tc.mutate(&in)
			r := calculate(t, in)
			if r.Decision != "needs_evidence" || r.CloseRecommended || r.Verification.Decision != "ready_to_close" || r.Review.Reason != tc.reason {
				t.Fatalf("premature recommendation %+v", r.Review)
			}
		})
	}
}

func TestLateDataAndOldObservations(t *testing.T) {
	in := mustInput(t, "recurrence")
	// A later export containing old grants cannot prove recurrence.
	i := len(in.Exports) - 1
	in.Exports[i].Document = bytes.ReplaceAll(in.Exports[i].Document, []byte("10:11:10Z"), []byte("10:04:19Z"))
	r := calculate(t, in)
	if r.Current.RoundNumber() != 1 || r.Decision != "needs_evidence" || r.CloseRecommended || r.Review.State != "accepted" {
		t.Fatal("stale observations changed the historical case")
	}
	in = mustInput(t, "recurrence")
	in.Review.At = in.At
	r = calculate(t, in)
	if r.CloseRecommended || r.Review.Reason != "review_superseded" || r.Current.RoundNumber() != 1 {
		t.Fatal("review signed after newer evidence was accepted")
	}
	in = mustInput(t, "recovery")
	// A business ledger known after the verification cutoff cannot fill the gap.
	in.KnownAt = in.At.Add(time.Minute)
	in.Exports[len(in.Exports)-1].AvailableAt = in.KnownAt
	r = calculate(t, in)
	if r.CloseRecommended || r.Summary.Positive.Pending != 4 || r.Summary.Negative.Pending != 8 {
		t.Fatal("future knowledge entered an earlier review")
	}
}
