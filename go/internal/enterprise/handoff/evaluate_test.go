package handoff

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"
)

func rawInput(t *testing.T, v Input) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func result(t *testing.T, in []byte) Report {
	t.Helper()
	r, err := Evaluate(in)
	if err != nil {
		t.Fatal(err)
	}
	if !r.ReadOnly || r.ExpansionRecommended || r.Mode != "synthetic" || r.Schema != ReportSchema ||
		len(r.Rounds) != 2 || len(r.Pairs) != 4 || len(r.Rows) != 12 || len(r.Timing) != 9 || len(r.Reasons) == 0 ||
		r.Reason != r.Reasons[0] || r.Action.EN == "" || r.Action.ZH == "" {
		t.Fatal("incomplete or unsafe comparison", r.Summary)
	}
	for _, p := range r.Pairs {
		for _, x := range []RunResult{p.Existing, p.CatchClaw} {
			if x.Completed+x.Waiting != 3 || x.Total != 3 || x.OnTime+x.Cancelled+x.Overdue != x.Total || (x.Seconds == nil) != (x.Waiting > 0) {
				t.Fatal("denominator or completion drift", x)
			}
		}
	}
	for _, metric := range r.Timing {
		for _, m := range []Distribution{metric.Existing, metric.CatchClaw} {
			if m.Total != m.Completed+m.Unknown+m.Waiting || (m.Completed == 0) != (m.MedianSeconds == nil) || (m.Completed == 0) != (m.P90Seconds == nil) {
				t.Fatal(metric)
			}
		}
	}
	if r.State == "hold" || r.State == "stop" {
		if r.Summary.NetMinutes != nil || r.Summary.PaybackRounds != nil || r.Rounds[0].NetMinutes != nil || r.Rounds[1].NetMinutes != nil {
			t.Fatal("incomplete observations credited")
		}
	}
	return r
}

func scenario(t *testing.T, name string) Report {
	t.Helper()
	b, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	return result(t, b)
}

func metric(t *testing.T, r Report, name string) Metric {
	t.Helper()
	for _, m := range r.Timing {
		if m.Name == name {
			return m
		}
	}
	t.Fatal("missing metric", name)
	return Metric{}
}

func TestHandoffPairedTruthAndTiming(t *testing.T) {
	b := Sample()
	saved := bytes.Clone(b)
	r := result(t, b)
	s := r.Summary
	if r.State != "met" || r.Reason != "comparison_met" || s.Teams != 2 || s.Deployments != 3 || s.Pairs != 4 ||
		s.CompletePairs != 4 || s.Rows != 12 || s.CompleteRows != 12 || s.Waiting+s.Critical+s.Duplicates+s.Unknown != 0 {
		t.Fatal(s, r.Reasons)
	}
	if s.Existing.Minutes != 160 || s.CatchClaw.Minutes != 80 || s.Existing.Onboarding != 10 || s.CatchClaw.Onboarding != 90 ||
		s.Existing.Investigation != 88 || s.CatchClaw.Investigation != 36 || s.Existing.Review != 40 || s.CatchClaw.Review != 24 ||
		s.Existing.Supplement != 16 || s.CatchClaw.Supplement != 12 || s.Existing.FalsePositive != 8 || s.CatchClaw.FalsePositive != 4 ||
		s.Existing.Maintenance != 8 || s.CatchClaw.Maintenance != 4 || *s.NetMinutes != 80 || *s.PaybackRounds != 2 {
		t.Fatal("operating minutes or setup costs conflated", s)
	}
	if r.Rounds[0].First != Existing || r.Rounds[1].First != Product || r.Rounds[0].RoundID == r.Rounds[1].RoundID {
		t.Fatal(r.Rounds)
	}
	for _, rr := range r.Rounds {
		if !rr.Faster || !rr.Reused || rr.Pairs != 2 || rr.CompletePairs != 2 || *rr.NetMinutes != 40 {
			t.Fatal(rr)
		}
	}
	for i, p := range r.Pairs {
		off := []int64{120, 0, 180, 0}[i]
		if *p.Existing.Seconds != 1560+off || *p.CatchClaw.Seconds != 780+off ||
			(i < 2) != p.Existing.StartedAt.Before(p.CatchClaw.StartedAt) || p.Existing.ObservedThrough.Sub(p.Existing.StartedAt) != time.Hour {
			t.Fatal("incorrect replay clock", p)
		}
	}
	for i, row := range r.Rows {
		risk := i == 0 || i == 3 || i == 4 || i == 10
		if (row.Expected.Decision == "risk") != risk || (row.Expected.Action == "repair") != risk ||
			(row.Expected.OwnerRef == "team-support") != (i%3 == 0) || row.Existing.Outcome != row.Expected ||
			row.CatchClaw.Outcome != row.Expected || row.Existing.ReceiptRef == row.CatchClaw.ReceiptRef {
			t.Fatal("wrong frozen label", i, row)
		}
	}
	for _, want := range []struct {
		name           string
		n              int
		oldMed, newMed float64
		oldP90, newP90 int64
	}{
		{"source_delay", 2, 150, 150, 180, 180},
		{"queue", 12, 240, 120, 300, 150},
		{"collection", 12, 600, 300, 600, 300},
		{"decision", 12, 300, 150, 300, 150},
		{"receipt", 12, 360, 180, 360, 180},
		{"rework", 12, 0, 0, 0, 0},
		{"from_occurrence", 6, 1650, 900, 1740, 960},
		{"from_observation", 6, 1500, 750, 1560, 780},
		{"advisory_list", 2, 1560, 780, 1560, 780},
	} {
		m := metric(t, r, want.name)
		if m.Existing.Total != want.n || m.CatchClaw.Total != want.n || *m.Existing.MedianSeconds != want.oldMed ||
			*m.CatchClaw.MedianSeconds != want.newMed || *m.Existing.P90Seconds != want.oldP90 || *m.CatchClaw.P90Seconds != want.newP90 {
			t.Fatal(m)
		}
	}
	if !bytes.Equal(b, saved) || !reflect.DeepEqual(r, scenario(t, "default")) {
		t.Fatal("non-repeatable comparison")
	}
	b[0] = 0
	if !bytes.Equal(saved, Sample()) {
		t.Fatal("mutable fixture")
	}
}

func TestHandoffDecisionMatrix(t *testing.T) {
	for _, tc := range []struct {
		name, state, reason      string
		completed, rows, waiting int
	}{
		{"default", "met", "comparison_met", 4, 12, 0},
		{"rework", "met", "comparison_met", 4, 12, 0},
		{"missing", "hold", "incomplete_handoff", 3, 11, 1},
		{"missing-run", "hold", "incomplete_handoff", 3, 9, 3},
		{"unfinished", "hold", "incomplete_handoff", 3, 11, 1},
		{"cancelled", "hold", "incomplete_handoff", 3, 11, 1},
		{"unclaimed", "hold", "incomplete_handoff", 3, 11, 1},
		{"duplicate", "hold", "duplicate_delivery", 3, 11, 1},
		{"wrong-owner", "stop", "critical_error", 3, 11, 1},
		{"wrong-close", "stop", "critical_error", 3, 11, 1},
		{"missed-risk", "stop", "critical_error", 3, 11, 1},
		{"disclosure", "stop", "critical_error", 3, 11, 1},
		{"unknown-origin", "hold", "unknown_origin", 4, 12, 0},
		{"unknown-version", "hold", "evidence_gap", 3, 11, 2},
		{"missing-cost", "hold", "missing_effort", 4, 12, 0},
		{"slower", "observe", "slower_delivery", 4, 12, 0},
		{"mapping-change", "observe", "mapping_changed", 4, 12, 0},
		{"extra-cost", "observe", "no_net_saving", 4, 12, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scenario(t, tc.name)
			s := r.Summary
			if r.State != tc.state || r.Reason != tc.reason || s.CompletePairs != tc.completed || s.CompleteRows != tc.rows ||
				s.Pairs != 4 || s.Rows != 12 || s.Waiting != tc.waiting || (s.Critical > 0) != (tc.state == "stop") ||
				(s.PaybackRounds != nil) != (tc.state == "met") {
				t.Fatalf("%s: %v %+v", r.State, r.Reasons, s)
			}
		})
	}
	if b, err := Scenario("unregistered"); err == nil || b != nil {
		t.Fatal("unsupported scenario")
	}
}

func TestHandoffMissingTimeAndIncompleteLists(t *testing.T) {
	r := scenario(t, "missing")
	m := metric(t, r, "advisory_list").CatchClaw
	if m.Total != 2 || m.Completed != 1 || m.Waiting != 1 || m.WaitingSeconds != 3600 || r.Rows[5].CatchClaw.Reason != "missing_row" ||
		r.Pairs[1].CatchClaw.Seconds != nil || r.Pairs[1].CatchClaw.Completed != 2 {
		t.Fatal(m, r.Pairs[1])
	}
	r = scenario(t, "unknown-origin")
	m = metric(t, r, "from_occurrence").CatchClaw
	fallback := metric(t, r, "from_observation").CatchClaw
	if m.Total != 6 || m.Unknown != 3 || m.Completed != 3 || fallback.Completed != 6 || *m.MedianSeconds != 930 ||
		*fallback.MedianSeconds != 750 || r.Pairs[0].Origin != "observed" || *r.Pairs[0].CatchClaw.Seconds != 780 {
		t.Fatal(m, fallback)
	}
	r = scenario(t, "rework")
	if *r.Rows[0].CatchClaw.Seconds != 1110 || r.Rows[0].CatchClaw.Rework != 1 || *r.Pairs[0].CatchClaw.Seconds != 1110 ||
		*r.Summary.NetMinutes != 76 {
		t.Fatal("return lost a stage", r.Rows[0], r.Summary)
	}
	r = scenario(t, "extra-cost")
	if *r.Summary.NetMinutes != 20 || *r.Rounds[1].NetMinutes != -20 {
		t.Fatal("a profitable first round hid the second", r.Rounds)
	}
	r = scenario(t, "unfinished")
	if r.Rows[0].CatchClaw.WaitingSeconds != 3720 || r.Pairs[0].CatchClaw.Overdue != 1 {
		t.Fatal(r.Rows[0])
	}
	r = scenario(t, "cancelled")
	if r.Pairs[0].CatchClaw.Cancelled != 1 {
		t.Fatal(r.Pairs[0])
	}
	r = scenario(t, "unclaimed")
	if r.Pairs[0].CatchClaw.Unclaimed != 1 {
		t.Fatal(r.Pairs[0])
	}
}

func TestHandoffOrderAndRepetition(t *testing.T) {
	v := sampleInput("default")
	before := result(t, rawInput(t, v))
	for _, x := range []*Export{&v.Existing, &v.CatchClaw} {
		slices.Reverse(x.Runs)
		for _, run := range x.Runs {
			slices.Reverse(run.Rows)
		}
	}
	if after := result(t, rawInput(t, v)); !reflect.DeepEqual(before, after) {
		t.Fatal("delivery order changed results")
	}
	v.CatchClaw.Runs = []Run{}
	r := result(t, rawInput(t, v))
	if r.State != "hold" || r.Summary.CompletePairs != 0 || r.Summary.CompleteRows != 0 || r.Summary.Waiting != 12 ||
		metric(t, r, "advisory_list").CatchClaw.MedianSeconds != nil {
		t.Fatal("empty export counted as zero time", r.Summary)
	}
}

func TestHandoffNearestRank(t *testing.T) {
	ms := series{data: []int64{1, 3, 4, 8, 9, 11, 13, 16, 18, 19}}
	if p := ms.summarize(); *p.MedianSeconds != 10 || *p.P90Seconds != 18 {
		t.Fatal(p)
	}
	ms.add(0)
	if p := ms.summarize(); *p.MedianSeconds != 9 || *p.P90Seconds != 18 {
		t.Fatal(p)
	}
}
