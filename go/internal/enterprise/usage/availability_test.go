package usage

import (
	"slices"
	"testing"
	"time"
)

func TestOutageAndIndependentRecovery(t *testing.T) {
	open := scenario(t, "outage")
	if open.Availability.WorstRecoveryMS != nil || open.Availability.Incidents != 1 || open.Availability.Recovered != 0 ||
		open.Tasks[0].Attempts[2].Outcome != "success" || !slices.Contains(open.Availability.Events[0].Reasons, "recovery_missing") {
		t.Fatal("a later successful call must not prove independent recovery")
	}
	decision(t, open, "", "recovery_ms", "needs_evidence", "recovery_unconfirmed")
	resolved := scenario(t, "recovered")
	amount(t, resolved.Availability.WorstRecoveryMS, 240000)
	if open.Summary.Totals != resolved.Summary.Totals || open.Availability.Incidents != resolved.Availability.Incidents {
		t.Fatal("recovery rewrote failures or charges")
	}

	cases := map[string]func(*Input){
		"recovery_unhealthy":         func(in *Input) { in.Recoveries[0].Outcome = "unhealthy" },
		"recovery_not_after_outage":  func(in *Input) { in.Recoveries[0].At = in.Incidents[0].At },
		"recovery_missing":           func(in *Input) { in.Recoveries[0].KnownAt = in.KnownAt.Add(time.Millisecond) },
		"recovery_source_incomplete": func(in *Input) { in.Sources[4].Complete = false },
		"failure_before_outage":      func(in *Input) { in.Incidents[0].At = in.Calls[1].At; in.Incidents[0].KnownAt = in.Incidents[0].At },
		"failure_after_recovery":     func(in *Input) { in.Recoveries[0].At = in.Calls[3].At },
		"outage_source_incomplete":   func(in *Input) { in.Sources[3].Complete = false },
		"outage_conflict": func(in *Input) {
			v := in.Incidents[0]
			v.At = v.At.Add(-time.Minute)
			in.Incidents = append(in.Incidents, v)
		},
		"recovery_conflict": func(in *Input) {
			v := in.Recoveries[0]
			v.Outcome = "unhealthy"
			in.Recoveries = append(in.Recoveries, v)
		},
	}
	for reason, edit := range cases {
		t.Run(reason, func(t *testing.T) {
			in := fixture(t)
			edit(&in)
			r := review(t, in)
			if r.Availability.Recovered != 0 || r.Availability.WorstRecoveryMS != nil || !slices.Contains(r.Availability.Events[0].Reasons, reason) {
				t.Fatalf("incorrect recovery proof: %+v", r.Availability)
			}
			decision(t, r, "", "recovery_ms", "needs_evidence", "recovery_unconfirmed")
		})
	}
}

func TestIncidentCoverageAndAttribution(t *testing.T) {
	in := fixture(t)
	for i := range in.Calls {
		in.Calls[i].IncidentID = ""
	}
	unrelated := review(t, in)
	if len(unrelated.Availability.AffectedTasks) > 0 || unrelated.Availability.Recovered != 1 {
		t.Fatal("tasks joined by adjacent time")
	}
	in.Incidents = []Incident{}
	orphan := review(t, in)
	if orphan.Availability.Incidents != 0 || orphan.Availability.Recovered != 0 {
		t.Fatal("unbound recovery invented outage")
	}
	decision(t, orphan, "", "recovery_ms", "needs_evidence", "recovery_unconfirmed")
	in.Recoveries = []Recovery{}
	in.Isolations = []Incident{}
	noIncident := review(t, in)
	decision(t, noIncident, "", "recovery_ms", "skipped", "no_incident")
	in.Sources[3].Complete = false
	unknown := review(t, in)
	decision(t, unknown, "", "recovery_ms", "needs_evidence", "recovery_unconfirmed")
	in = fixture(t)
	other := in.Incidents[0]
	other.EvidenceRef = "outage-another"
	other.IncidentID = "not-linked"
	in.Incidents = append(in.Incidents, other)
	partial := review(t, in)
	if partial.Availability.Incidents != 2 || partial.Availability.Recovered != 1 || partial.Availability.WorstRecoveryMS != nil {
		t.Fatal("partial recovery credited too broadly")
	}
	f := decision(t, partial, "", "recovery_ms", "exceeded", "verified_minimum_exceeded")
	amount(t, f.LowerBound, 240000)
}

func TestRetryChainAndPeriodBoundaries(t *testing.T) {
	in := fixture(t)
	in.Calls[1].RetryOf = in.Calls[3].AttemptID
	r := review(t, in)
	decision(t, r, "usage-compose", "retries", "needs_evidence", "retry_chain_invalid")
	if r.Tasks[0].Retries != 1 || r.Summary.SettledAttempts != 5 || r.Summary.IncompleteAttempts != 1 {
		t.Fatal("broken retry chain modified independent billing")
	}
	in = fixture(t)
	in.Calls[0].RetryOf = in.Calls[1].AttemptID
	decision(t, review(t, in), "usage-compose", "retries", "exceeded", "verified_minimum_exceeded")
	in = fixture(t)
	in.Calls[3].Outcome = "success"
	in.Calls[3].IncidentID = ""
	decision(t, review(t, in), "usage-search", "retries", "exceeded", "retry_after_success")
	in = fixture(t)
	in.Meters[0].At = in.WindowStart
	in.Bills[2].At = in.WindowStart
	r = review(t, in)
	if !slices.Contains(r.Tasks[0].Attempts[0].Reasons, "meter_before_call") || !slices.Contains(r.Tasks[0].Attempts[2].Reasons, "billing_before_call") {
		t.Fatal("pre-call receipts counted")
	}
	in = fixture(t)
	in.Recoveries[0].At = in.At
	in.Recoveries[0].KnownAt = in.KnownAt
	r = review(t, in)
	amount(t, r.Availability.WorstRecoveryMS, 1680000)
}

func TestIntegerRoundingAndZeroAmounts(t *testing.T) {
	in := fixture(t)
	in.Tasks = in.Tasks[:1]
	in.Calls = in.Calls[:3]
	in.Meters = in.Meters[:3]
	in.Bills = in.Bills[:3]
	in.CurrentPolicy.Limits["error_ppm"] = 666666
	in.CurrentPolicy.Limits["settled_micros"] = 0
	for i := range in.Bills {
		in.Bills[i].AmountMicros = 0
	}
	r := review(t, in)
	amount(t, r.Availability.ErrorPPM, 666667)
	amount(t, r.Availability.ErrorBudget, 1)
	amount(t, r.Availability.RemainingBudget, -1)
	decision(t, r, "", "error_ppm", "exceeded", "above_limit")
	f := decision(t, r, "usage-compose", "settled_micros", "within", "within_limit")
	amount(t, f.Actual, 0)
	amount(t, r.Tasks[0].Attempts[2].SettledMicros, 0)
	amount(t, r.Tasks[0].CostDeltaMicros, -700000)
	in.CurrentPolicy.Limits["error_ppm"] = 666667
	pass := review(t, in)
	amount(t, pass.Availability.RemainingBudget, 0)
	decision(t, pass, "", "error_ppm", "within", "within_limit")
}
