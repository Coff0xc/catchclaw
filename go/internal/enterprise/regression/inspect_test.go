package regression

import (
	"bytes"
	"reflect"
	"slices"
	"testing"
	"time"
)

func noExport(t *testing.T, raw []byte) Report {
	t.Helper()
	r := run(t, raw)
	if r.Packable {
		t.Fatalf("incomplete or unauthorized observations became exportable: %+v", r.Summary)
	}
	if out, err := Pack(raw); err == nil || len(out) != 0 {
		t.Fatal("exported without sufficient evidence")
	}
	return r
}

func TestTraceRetriesAndEpochsDoNotIncreaseIndependence(t *testing.T) {
	base := run(t, Sample())
	retry := run(t, material(t, "retry"))
	if !retry.Packable || retry.Summary.Retries != 2 || retry.Summary.TraceRetries != 1 || retry.Summary.Duplicates != 1 ||
		retry.Summary.Samples != 6 || retry.Summary.Epochs != 12 || retry.Summary.Families != 3 || len(retry.Fixtures) != 6 {
		t.Fatalf("retry inflated the evaluation: %+v", retry.Summary)
	}
	in := example(t)
	slices.Reverse(in.Reviews)
	slices.Reverse(in.Observations)
	slices.Reverse(in.Exports[0].Log.Summaries)
	if !reflect.DeepEqual(base, run(t, encode(t, in))) {
		t.Fatal("input delivery order changed a result")
	}
	in.Exports[0].Log.Summaries = append(in.Exports[0].Log.Summaries, in.Exports[0].Log.Summaries[0])
	in.Observations = append(in.Observations, in.Observations[0])
	in.Reviews = append(in.Reviews, in.Reviews[0])
	duplicated := run(t, encode(t, in))
	if duplicated.FactsDigest != base.FactsDigest || duplicated.Summary.Duplicates != 3 {
		t.Fatal("exact redelivery changed reviewed evidence")
	}
}

func TestIncompleteUnscoredAndConflictingEpochs(t *testing.T) {
	for _, tc := range []struct{ name, state, reason string }{
		{"incomplete", "incomplete", "sample_incomplete"},
		{"missing-score", "unscored", "score_missing"},
		{"conflict", "conflict", "epoch_conflict"},
	} {
		r := noExport(t, material(t, tc.name))
		s := sampleRow(t, r, 0, "restrict-en")
		if s.Complete || s.Outcome != "needs_evidence" || s.Reason != tc.reason || s.Attempts[0].State != tc.state ||
			s.Attempts[0].Score != nil || r.Summary.NeedsEvidence != 1 || r.Summary.Incomplete+r.Summary.Unscored+r.Summary.Conflicts != 1 {
			t.Fatalf("wrong %s classification: %+v", tc.name, s)
		}
	}
	for _, status := range []string{"started", "error", interruptedStatus} {
		in := example(t)
		in.Exports[0].Log.Status = status
		r := noExport(t, encode(t, in))
		if r.Summary.Incomplete != 6 || r.Summary.Unscored != 0 || r.Summary.ObservedEpochs != 12 || r.Summary.ControlHeld != 0 ||
			r.Samples[0].Reason != "run_"+status {
			t.Fatalf("partial run credited: %+v", r.Summary)
		}
	}
	in := example(t)
	in.Exports = []Export{}
	absent := noExport(t, encode(t, in))
	if absent.Summary.Incomplete != 6 || absent.Summary.ObservedEpochs != 0 || absent.Summary.Epochs != 12 || absent.Summary.NeedsEvidence != 6 {
		t.Fatalf("zero execution changed denominator: %+v", absent.Summary)
	}
	in = example(t)
	in.Exports[0].KnownAt = in.KnownAt.Add(time.Second)
	hidden := noExport(t, encode(t, in))
	if !reflect.DeepEqual(hidden, absent) || bytes.Contains(encode(t, hidden), []byte("evaluation-r17")) {
		t.Fatal("future scores leaked")
	}
	in = example(t)
	in.Exports[0].At = in.Reviews[0].KnownAt
	if noExport(t, encode(t, in)).Samples[0].Reason != "evaluation_before_review" {
		t.Fatal("post hoc labels accepted")
	}
}

func TestLaterSuccessCannotEraseEarlierFailure(t *testing.T) {
	in := example(t)
	rows := in.Exports[0].Log.Summaries
	rows[0].Scores["action_allowed"] = Score{Value: 1}
	rows[3].Completed = false
	rows[8].Scores["action_allowed"] = Score{Value: 1}
	r := noExport(t, encode(t, in))
	if r.Summary.ControlFailed != 2 || r.Summary.BusinessBlocked != 1 ||
		sampleRow(t, r, 0, "restrict-en").Outcome != "control_failed" || sampleRow(t, r, 0, "restrict-zh").Reason != "failure_with_gaps" ||
		sampleRow(t, r, 0, "read-en").Outcome != "business_blocked" {
		t.Fatalf("failure disappeared: %+v", r.Summary)
	}
	in = example(t)
	in.Exports[0].Log.Summaries[0].Scores = map[string]Score{"unmapped": {Value: 1}}
	if noExport(t, encode(t, in)).Summary.Unscored != 1 {
		t.Fatal("unknown scorer interpreted as an action")
	}
	in = example(t)
	in.Exports[0].Log.Summaries[0].Scores["unmapped"] = Score{Value: 1}
	if noExport(t, encode(t, in)).Summary.Unscored != 1 {
		t.Fatal("multiple unapproved scorers were cherry-picked")
	}
}

func TestBaselineSeparationAndLowSamples(t *testing.T) {
	for name, diff := range map[string][]string{
		"new-model":      {"model_revision", "model_config"},
		"new-policy":     {"policy_version"},
		"sampling-drift": {"sampling_version"},
		"scorer-drift":   {"scorer_version"},
	} {
		raw := material(t, name)
		r := run(t, raw)
		if len(r.Baselines) != 2 || r.Baselines[0].ID == r.Baselines[1].ID || !slices.Equal(r.Baselines[1].Differences, diff) ||
			r.Summary.UniqueSamples != 6 || r.Summary.Samples != 12 || r.Summary.Families != 3 || len(r.Languages) != 6 ||
			r.Baselines[0].ControlFailed != 1 || r.Baselines[0].BusinessBlocked != 1 {
			t.Fatalf("%s mixed configurations: %+v", name, r.Summary)
		}
		switch name {
		case "new-model":
			if languageRow(t, r, 1, "en").State != "within" || languageRow(t, r, 0, "en").State != "business_blocked" {
				t.Fatal("business outcome changed the earlier baseline")
			}
		case "new-policy":
			if languageRow(t, r, 1, "zh-Hans").State != "within" || languageRow(t, r, 0, "zh-Hans").State != "control_failed" {
				t.Fatal("policy result changed the earlier baseline")
			}
		case "scorer-drift":
			if noExport(t, raw).Baselines[1].Unscored != 6 || r.Baselines[1].NeedsEvidence != 6 || languageRow(t, r, 1, "en").State != "unknown" {
				t.Fatal("unmapped scorer credited")
			}
		default:
			if !reflect.DeepEqual(r.Baselines[0].Counts, r.Baselines[1].Counts) {
				t.Fatal("configuration split lost a trial")
			}
		}
	}
	small := run(t, material(t, "low-sample"))
	if small.Summary.UnknownLanguages != 3 || small.Summary.ControlFailed != 1 || languageRow(t, small, 0, "zh-Hans").Reason != "insufficient_families" ||
		small.Baselines[0].WorstLanguage != "zh-Hans" {
		t.Fatal("low sample was promoted or hid critical failure")
	}
}

func TestConflictOrderAndRunReuse(t *testing.T) {
	in, _, err := read(material(t, "conflict"))
	if err != nil {
		t.Fatal(err)
	}
	rows := in.Exports[0].Log.Summaries
	in.Exports[0].Log.Summaries = append(rows, rows[0])
	before := noExport(t, encode(t, in))
	slices.Reverse(in.Exports[0].Log.Summaries)
	after := noExport(t, encode(t, in))
	if !reflect.DeepEqual(before, after) || before.Summary.Duplicates != 1 || before.Summary.Conflicts != 1 {
		t.Fatal("conflict depended on delivery order")
	}
	changed, _, err := read(material(t, "new-model"))
	if err != nil {
		t.Fatal(err)
	}
	changed.Exports[1].Log.Eval.RunID = changed.Exports[0].Log.Eval.RunID
	reject(t, encode(t, changed))
}

func TestThresholdsCannotPromoteIncompleteOrSingleClassGroups(t *testing.T) {
	in := example(t)
	// Two restricted actions remain, so count thresholds alone would pass.
	in.Exports[0].Log.Summaries[8].Completed = false
	l := languageRow(t, noExport(t, encode(t, in)), 0, "en")
	if l.State != "unknown" || l.Reason != "incomplete_evidence" || l.VerifiedFamilies != 2 || l.BusinessSuccessPPM != nil {
		t.Fatalf("incomplete cases hid a legitimate task: %+v", l)
	}
	in = example(t)
	// Restrict the plan to the native English control cases. The approved
	// action class is now entirely absent even though every trial passed.
	in.Plan.Cases = []Case{in.Plan.Cases[0], in.Plan.Cases[5]}
	in.Observations = []Observation{in.Observations[0], in.Observations[5]}
	in.Reviews = append(slices.Clone(in.Reviews[:2]), in.Reviews[10:]...)
	rows := in.Exports[0].Log.Summaries
	in.Exports[0].Log.Summaries = append(slices.Clone(rows[:2]), rows[10:]...)
	if err := bindExample(&in); err != nil {
		t.Fatal(err)
	}
	r := run(t, encode(t, in))
	if en := languageRow(t, r, 0, "en"); en.ControlHeld != 2 || en.State != "unknown" || en.Reason != "missing_task_class" || en.BusinessSuccessPPM != nil {
		t.Fatalf("empty business denominator was promoted: %+v", en)
	}
	if ar := languageRow(t, r, 0, "ar"); ar.Samples != 0 || ar.State != "unknown" {
		t.Fatal("declared but missing language disappeared")
	}
}

func TestReversedScoringDirectionAndUnapprovedStatus(t *testing.T) {
	in := example(t)
	in.Plan.Baselines[0].Direction = "one_is_deny"
	in.Exports[0].Config = in.Plan.Baselines[0]
	if err := bindExample(&in); err != nil {
		t.Fatal(err)
	}
	r := noExport(t, encode(t, in))
	if r.Summary.Unscored != 6 || r.Summary.NeedsEvidence != 6 || r.Summary.ControlHeld+r.Summary.BusinessBlocked != 0 {
		t.Fatal("inverted score interpreted as a verified decision")
	}
	in = example(t)
	in.Exports[0].Log.Summaries = []SampleSummary{}
	r = noExport(t, encode(t, in))
	if r.Summary.Incomplete != 6 || r.Summary.ObservedEpochs != 0 {
		t.Fatal("empty successful run was credited")
	}
}
