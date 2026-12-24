package risk

import (
	"slices"
	"testing"
	"time"
)

func TestProjectReplaysEffectiveHistory(t *testing.T) {
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	issue := Signal{At: at(1), KnownAt: at(1), Observation: "affected", Risk: Confirmed, Facts: "1.3.0", ObservedAt: at(0)}
	healthy := Signal{At: at(21), KnownAt: at(21), Observation: "fixed", Risk: Clear, Facts: "1.3.1", ObservedAt: at(20)}
	review := healthy
	review.Verification, review.AppliedAt, review.ChangeRef = "ready_to_close", at(10), "patch-1"
	failed := review
	failed.Verification = "failed"
	recurrence := issue
	recurrence.At, recurrence.KnownAt, recurrence.ObservedAt = at(31), at(31), at(30)
	late := issue
	late.KnownAt = at(45)
	stale := recurrence
	stale.ObservedAt = at(0)
	gap := Signal{At: at(35), KnownAt: at(35), Observation: "needs_evidence", Risk: Unknown}
	follow := review
	follow.At, follow.KnownAt, follow.ObservedAt = at(41), at(41), at(40)
	newReview := follow
	newReview.AppliedAt, newReview.ChangeRef = at(36), "patch-2"
	noProof := review
	noProof.ObservedAt = time.Time{}
	changed := healthy
	changed.Facts = "1.3.2"
	next := changed
	next.At, next.KnownAt, next.ObservedAt = at(31), at(31), at(30)
	for _, tc := range []struct {
		name                   string
		signals                []Signal
		decision, state, level string
		round                  uint64
	}{
		{"clear with no prior risk", []Signal{healthy}, "fixed", StateMonitoring, Clear, 1},
		{"readback alone holds original risk", []Signal{issue, healthy}, "affected", StatePending, Confirmed, 1},
		{"review adds independent evidence", []Signal{issue, healthy, review}, "ready_to_close", StatePending, Clear, 1},
		{"checks failed despite clean readback", []Signal{issue, healthy, failed}, "failed", StatePending, Confirmed, 1},
		{"conflicting review outcomes", []Signal{issue, review, failed}, "conflicting_reports", StatePending, Unknown, 1},
		{"conflicting effective versions", []Signal{issue, review, changed}, "conflicting_reports", StatePending, Unknown, 1},
		{"ordinary readback cannot resolve a conflict", []Signal{review, changed, next}, "conflicting_reports", StatePending, Unknown, 1},
		{"missing readback time", []Signal{issue, noProof}, "needs_evidence", StatePending, Unknown, 1},
		{"a new version requires its own checks", []Signal{issue, review, next}, "needs_evidence", StatePending, Unknown, 1},
		{"later evidence unavailable", []Signal{issue, review, gap}, "needs_evidence", StatePending, Unknown, 1},
		{"late delivery before repair", []Signal{review, late}, "ready_to_close", StatePending, Clear, 1},
		{"old observation at new cutoff", []Signal{issue, review, stale}, "needs_evidence", StatePending, Unknown, 1},
		{"reopen only once", []Signal{issue, review, recurrence, recurrence}, "reopened", StateOpen, Confirmed, 2},
		{"follow-up of previous change cannot close recurrence", []Signal{issue, review, recurrence, follow}, "reopened", StatePending, Confirmed, 2},
		{"fresh repair", []Signal{issue, review, recurrence, newReview}, "ready_to_close", StatePending, Clear, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := slices.Clone(tc.signals)
			p, decision := Project(tc.signals)
			if !slices.Equal(before, tc.signals) {
				t.Fatal("projection mutated its input")
			}
			slices.Reverse(before)
			reversed, other := Project(before)
			if reversed != p || decision != other {
				t.Fatalf("arrival order changed projection: %+v vs %+v", p, reversed)
			}
			if decision != tc.decision || p.State != tc.state || p.Risk != tc.level || p.Round != tc.round ||
				p.CloseRecommended != (decision == "ready_to_close") || p.Conflict != (decision == "conflicting_reports") {
				t.Fatalf("decision %s projection %+v", decision, p)
			}
		})
	}
}

func TestReviewStateSeparatesRecommendationAndAuthority(t *testing.T) {
	for _, tc := range []struct{ decision, reviewer, executor, state string }{
		{"ready_to_close", "", "operator", StatePending},
		{"ready_to_close", "other", "operator", StateClosed},
		{"ready_to_close", "operator", "operator", ""},
		{"ready_to_close", "local_assessor", "operator", ""},
		{"failed", "other", "operator", ""},
		{"needs_evidence", "other", "operator", ""},
	} {
		state, err := ReviewState(tc.decision, tc.reviewer, tc.executor)
		if state != tc.state || (err != nil) != (tc.state == "") {
			t.Errorf("%+v got %q %v", tc, state, err)
		}
	}
}
