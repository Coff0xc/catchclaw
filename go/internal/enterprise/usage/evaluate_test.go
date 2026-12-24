package usage

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func scenario(t *testing.T, name string) Report {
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

func fixture(t *testing.T) Input {
	t.Helper()
	in, err := decode(Sample())
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func review(t *testing.T, in Input) Report {
	t.Helper()
	r, err := Evaluate(encode(t, in))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func find(t *testing.T, r Report, task, rule string) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Rule == rule && f.TaskID == task {
			return f
		}
	}
	t.Fatal("missing finding", task, rule)
	return Finding{}
}

func amount(t *testing.T, got *int64, want int64) {
	t.Helper()
	if got == nil || *got != want {
		t.Fatalf("expected %d, got %v", want, got)
	}
}

func decision(t *testing.T, r Report, task, rule, status, reason string) Finding {
	t.Helper()
	f := find(t, r, task, rule)
	if f.Current.Decision != status || f.Current.Reason != reason {
		t.Fatalf("%s %s: %+v", task, rule, f)
	}
	return f
}

func TestSyntheticScenarios(t *testing.T) {
	b := Sample()
	b[0] = '?'
	if _, err := Scenario("unknown"); err == nil || bytes.Equal(b, Sample()) {
		t.Fatal("sample escaped or unknown scenario accepted")
	}
	r := scenario(t, "default")
	if r.Schema != ReportSchema || !evidence.IsHash(r.FactsDigest) || r.DeploymentID != "router-live" ||
		r.Binding.BindingID != "bind-router-live-17" || r.OwnerRef != "platform-team" || r.Revision != "router-r17" ||
		!evidence.IsHash(r.DeploymentKey) || len(r.InventorySnapshots) != 2 || len(r.InventoryEvidence) != 5 || len(r.Sources) != 6 {
		t.Fatalf("incorrect identity: %+v", r)
	}
	t.Logf("deployment %s facts %s", r.DeploymentKey, r.FactsDigest)
	if r.Summary != (Summary{Totals: Totals{ExpectedAttempts: 5, ObservedAttempts: 5, MeteredAttempts: 5, SettledAttempts: 5, Retries: 3,
		Failed: 3, Tokens: 4950, ComputeMS: 2280, SettledMicros: 1500000}, Tasks: 2, Within: 5, Exceeded: 7, Changes: 5}) {
		t.Fatalf("incorrect summary: %+v", r.Summary)
	}
	if len(r.Tasks) != 2 || r.Tasks[0].TaskID != "usage-compose" || r.Tasks[1].TaskID != "usage-search" ||
		r.Tasks[0].Retries != 2 || r.Tasks[0].SettledMicros != 1300000 || r.Tasks[1].Retries != 1 || len(r.Findings) != 12 {
		t.Fatal("task identity or budget lost")
	}
	amount(t, r.Tasks[0].CostDeltaMicros, 600000)
	amount(t, r.Tasks[1].CostDeltaMicros, -50000)
	a := r.Availability
	if a.Incidents != 1 || a.Recovered != 1 || !slices.Equal(a.AffectedTasks, []string{"usage-compose", "usage-search"}) {
		t.Fatalf("bad recovery: %+v", a)
	}
	amount(t, a.ErrorPPM, 600000)
	amount(t, a.ErrorBudget, 1)
	amount(t, a.RemainingBudget, -2)
	amount(t, a.WorstRecoveryMS, 240000)
	for _, name := range []string{"default", "before-settlement", "after-settlement", "conflict", "missing", "units", "outage", "recovered", "policy-change"} {
		got := scenario(t, name)
		t.Logf("%s: %+v", name, got.Summary)
		if got.Summary.Within+got.Summary.Exceeded+got.Summary.Pending+got.Summary.Skipped != len(got.Findings) {
			t.Fatal("unclassified finding")
		}
		for _, f := range got.Findings {
			if len(f.Evidence) == 0 || f.Action.EN == "" || f.Action.ZH == "" {
				t.Fatal("missing evidence references or guidance")
			}
		}
	}
}

func TestLateBillSameScopeAndStableProjection(t *testing.T) {
	early := scenario(t, "before-settlement")
	later := scenario(t, "after-settlement")
	if early.Summary.SettledAttempts != 4 || early.Summary.SettledMicros != 900000 || early.Summary.Pending != 2 ||
		early.Tasks[0].CostDeltaMicros != nil || !slices.Contains(early.Tasks[0].Attempts[2].Reasons, "billing_missing") ||
		bytes.Contains(encode(t, early), []byte("line-gen-3")) || bytes.Contains(encode(t, early), []byte("billing-gen-3")) {
		t.Fatalf("future charge exposed: %+v", early.Summary)
	}
	f := decision(t, early, "usage-compose", "settled_micros", "needs_evidence", "settlement_incomplete")
	if f.Actual != nil || !f.Changed || f.DecisionChanged {
		t.Fatal("pending charge treated as a threshold decision")
	}
	amount(t, f.LowerBound, 700000)
	f = decision(t, later, "usage-compose", "settled_micros", "exceeded", "above_limit")
	if f.Previous.Decision != "within" || !f.DecisionChanged || f.Change != "threshold_changed" {
		t.Fatal("policy attribution missing")
	}
	amount(t, f.Actual, 1300000)
	in := fixture(t)
	in.KnownAt = early.KnownAt
	in.Assets.KnownAt = in.KnownAt
	in.Bills = slices.Delete(in.Bills, 2, 3)
	if !reflect.DeepEqual(early, review(t, in)) {
		t.Fatal("a charge beyond known_at affected replay")
	}
	in.Bills[0].State = "estimate"
	est := review(t, in)
	if est.Summary.SettledMicros != 600000 || !slices.Contains(est.Tasks[0].Attempts[0].Reasons, "estimate_only") {
		t.Fatal("estimated price counted as settlement")
	}
}

func TestUnitsAndIndependentCoverage(t *testing.T) {
	r := scenario(t, "units")
	if r.Summary.SettledMicros != 850000 || r.Summary.SettledAttempts != 3 || r.Summary.MeteredAttempts != 4 ||
		!slices.Contains(r.Tasks[0].Attempts[2].Reasons, "currency_mismatch") || !slices.Contains(r.Tasks[1].Attempts[0].Reasons, "billing_unit_mismatch") ||
		!slices.Contains(r.Tasks[0].Attempts[0].Reasons, "meter_unit_mismatch") {
		t.Fatalf("units were merged: %+v", r.Summary)
	}
	r = scenario(t, "missing")
	if r.Summary.ObservedAttempts != 4 || r.Summary.MeteredAttempts != 3 || r.Summary.SettledAttempts != 4 ||
		r.Availability.ErrorPPM != nil || r.Availability.RemainingBudget != nil {
		t.Fatalf("bad missing denominator: %+v", r.Summary)
	}
	f := decision(t, r, "", "error_ppm", "exceeded", "verified_minimum_exceeded")
	amount(t, f.LowerBound, 600000)
	decision(t, r, "usage-compose", "tokens", "needs_evidence", "metering_incomplete")
	in := fixture(t)
	in.Sources[2].Complete = false
	lost := review(t, in)
	if lost.Summary.SettledAttempts != 0 || lost.Summary.MeteredAttempts != 5 || lost.Summary.Pending != 4 {
		t.Fatal("unavailable source crossed lanes")
	}
	in.Sources = slices.Delete(in.Sources, 2, 3)
	in.Bills = []Bill{}
	blank := review(t, in)
	if blank.Summary != lost.Summary {
		t.Fatal("missing source treated as zero cost")
	}
}

func TestFrozenPolicyReplay(t *testing.T) {
	base, next := scenario(t, "default"), scenario(t, "policy-change")
	if base.FactsDigest != next.FactsDigest || !reflect.DeepEqual(base.Tasks, next.Tasks) || next.Summary.Skipped != 2 {
		t.Fatal("a policy-only edit changed the reviewed observations")
	}
	f := decision(t, next, "usage-search", "compute_ms", "skipped", "rule_disabled")
	if f.Change != "disabled" || !f.DecisionChanged || f.Current.Limit != nil {
		t.Fatal("disabled rule was not explained")
	}
	in := fixture(t)
	delete(in.PreviousPolicy.Limits, "tokens")
	in.CurrentPolicy.Limits["error_ppm"] = 0
	changed := review(t, in)
	if changed.FactsDigest != base.FactsDigest || find(t, changed, "usage-compose", "tokens").Change != "enabled" {
		t.Fatal("changed policy contaminated facts")
	}
	amount(t, changed.Availability.RemainingBudget, -3)
	in.Bills[0].AmountMicros++
	if changed.FactsDigest == review(t, in).FactsDigest {
		t.Fatal("changed fact failed to update digest")
	}
}

func TestOrderDuplicatesAndConflicts(t *testing.T) {
	base := scenario(t, "default")
	in := fixture(t)
	slices.Reverse(in.Assets.Batches)
	slices.Reverse(in.Tasks)
	slices.Reverse(in.Sources)
	slices.Reverse(in.Meters)
	slices.Reverse(in.Calls)
	slices.Reverse(in.Bills)
	if !reflect.DeepEqual(base, review(t, in)) {
		t.Fatal("order changed review")
	}
	d := in.Bills[0]
	d.KnownAt = d.KnownAt.Add(time.Minute)
	in.Bills = append(in.Bills, d)
	in.Meters = append(in.Meters, in.Meters[0])
	in.Calls = append(in.Calls, in.Calls[0])
	dup := review(t, in)
	if dup.Summary.Duplicates != 3 {
		t.Fatal("redelivery lost")
	}
	dup.Summary.Duplicates = 0
	if !reflect.DeepEqual(base, dup) {
		t.Fatal("duplicate delivery changed facts")
	}
	r := scenario(t, "conflict")
	if r.Summary.Conflicts != 1 || r.Summary.SettledMicros != 900000 || !slices.Contains(r.Tasks[0].Attempts[2].Reasons, "billing_conflict") {
		t.Fatal("conflicting charge was arbitrarily resolved")
	}
	in = fixture(t)
	c, m := in.Calls[0], in.Meters[1]
	c.Outcome = "failed"
	m.InputTokens++
	in.Calls = append(in.Calls, c, c)
	in.Meters = append(in.Meters, m)
	left := review(t, in)
	slices.Reverse(in.Calls)
	slices.Reverse(in.Meters)
	if left.Summary.Conflicts != 2 || left.Summary.Duplicates != 1 || left.Summary.ObservedAttempts != 4 || left.Summary.MeteredAttempts != 3 ||
		!reflect.DeepEqual(left, review(t, in)) {
		t.Fatal("conflicting reports depend on order")
	}
}
