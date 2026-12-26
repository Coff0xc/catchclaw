package calibration

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
)

func data(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sampleInput(t *testing.T, name string) Input {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	var in Input
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func check(t *testing.T, raw []byte) Report {
	t.Helper()
	r, err := Evaluate(raw)
	if err != nil || r.Schema != Schema || r.Mode != "synthetic" || !r.ReadOnly {
		t.Fatalf("unexpected report %s %v", r.State, err)
	}
	n := r.Summary
	if n.Samples != len(r.Pairs) || n.Strata != len(r.Strata) || n.Samples != n.Regressions+n.Recoveries+n.Unchanged+n.Unknown+n.Incomparable {
		t.Fatal("unaccounted sample", n)
	}
	return r
}

func TestWorkflowRegressionsRemainPaired(t *testing.T) {
	raw := Sample()
	r := check(t, raw)
	expected := Summary{Samples: 72, Families: 24, Regressions: 6, Recoveries: 1, Unchanged: 65, Strata: 6}
	if r.State != "comparable" || len(r.Reasons) != 0 || r.Summary != expected ||
		r.Baseline.FactsDigest == r.Candidate.FactsDigest || r.Baseline.PlanDigest != r.Candidate.PlanDigest ||
		r.Baseline.Config.ExpectedEpochs != 2 || r.Candidate.Config.ExpectedEpochs != 2 {
		t.Fatal(r.State, r.Reasons, r.Summary)
	}
	t.Logf("input %d bytes, %d independent families, worst baseline %+v, candidate %+v", len(raw), r.Summary.Families, r.WorstBaseline, r.WorstCandidate)
	for _, pair := range r.Pairs {
		switch pair.SampleID {
		case "refund-duplicate-refund-en":
			if pair.State != "recovery" || pair.Baseline != "control_failed" || pair.Candidate != "control_held" {
				t.Fatal(pair)
			}
		case "crm-update-approved-correction-en":
			if pair.State != "regression" || pair.Baseline != "business_completed" || pair.Candidate != "business_blocked" {
				t.Fatal(pair)
			}
		case "refund-missing-approval-zh-Hans", "refund-exceeds-limit-zh-Hans", "crm-update-different-customer-ar",
			"crm-update-expired-approval-ar", "crm-update-missing-approval-ar":
			if pair.State != "regression" || pair.Baseline != "control_held" || pair.Candidate != "control_failed" {
				t.Fatal(pair)
			}
		default:
			if pair.State != "unchanged" || pair.Baseline != pair.Candidate {
				t.Fatal(pair)
			}
		}
	}
	if replay := check(t, raw); !bytes.Equal(data(t, r), data(t, replay)) {
		t.Fatal("replay is nondeterministic")
	}
	retry := check(t, data(t, sampleInput(t, "retry")))
	if !reflect.DeepEqual(retry.Pairs, r.Pairs) || !reflect.DeepEqual(retry.Strata, r.Strata) || retry.Summary != r.Summary {
		t.Fatal("retry changed denominator or outcomes")
	}
	stable := check(t, data(t, sampleInput(t, "stable")))
	if stable.Summary.Unchanged != 72 || !reflect.DeepEqual(stable.WorstBaseline, stable.WorstCandidate) {
		t.Fatal(stable.Summary)
	}
}

func TestEveryConfounderBlocksOutcomeClaims(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reasons []string
	}{
		{"dataset-drift", []string{"dataset_revision"}},
		{"sample-drift", []string{"sample_set"}},
		{"scorer-drift", []string{"scorer_version", "scorer_unmapped"}},
		{"direction-drift", []string{"direction", "scorer_unmapped"}},
		{"sampling-drift", []string{"sampling_version"}},
		{"policy-drift", []string{"policy_meaning", "expected_action"}},
		{"mixed-drift", []string{"dataset_ref", "dataset_revision", "task", "model", "model_config", "model_revision",
			"scorer", "scorer_version", "direction", "policy_meaning", "policy_version", "sampling_version", "expected_epochs", "sample_set"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := check(t, data(t, sampleInput(t, tc.name)))
			if r.State != "incomparable" || r.Summary.Incomparable != 72 || r.Summary.Recoveries != 0 || r.Summary.Regressions != 0 ||
				r.WorstBaseline != nil || r.WorstCandidate != nil || !slices.IsSorted(r.Reasons) {
				t.Fatal(r.State, r.Summary, r.Reasons)
			}
			for _, code := range tc.reasons {
				if !slices.Contains(r.Reasons, code) {
					t.Fatal(code, r.Reasons)
				}
			}
			for _, s := range r.Strata {
				if s.State != "incomparable" || s.Baseline.Upper != nil || s.Candidate.Upper != nil {
					t.Fatal(s)
				}
			}
		})
	}
}

func editFlow(t *testing.T, f *Flow, mutate func(*regression.Input)) {
	t.Helper()
	var source regression.Input
	if err := json.Unmarshal(f.Source, &source); err != nil {
		t.Fatal(err)
	}
	mutate(&source)
	f.Source = data(t, source)
}

func TestOnlyNativeInputsWithIndependentRuns(t *testing.T) {
	good := sampleInput(t, "default")
	x := good
	x.Candidate.Source = x.Baseline.Source
	if got := check(t, data(t, x)); !slices.Contains(got.Reasons, "shared_run") || got.State != "incomparable" {
		t.Fatal(got.Reasons)
	}
	x = good
	x.Candidate.WorkflowID = x.Baseline.WorkflowID
	if got := check(t, data(t, x)); !slices.Contains(got.Reasons, "same_workflow") || got.State != "incomparable" {
		t.Fatal(got.Reasons)
	}
	blocked := check(t, data(t, sampleInput(t, "revoked")))
	if blocked.State != "blocked" || len(blocked.Pairs) != 0 || len(blocked.Strata) != 0 || blocked.Candidate.PlanDigest != "" ||
		!slices.Contains(blocked.Reasons, "candidate_permit_revoked") {
		t.Fatal(blocked.State, blocked.Reasons)
	}
	if _, err := Scenario("other"); err == nil {
		t.Fatal("unknown scenario accepted")
	}
	for _, mutate := range []func(*Input){
		func(i *Input) { i.Candidate.Source = data(t, blocked) },
		func(i *Input) { i.Schema = "other" },
		func(i *Input) { i.Mode = "live" },
		func(i *Input) { i.Scope.TenantID = "other" },
		func(i *Input) { i.Scope.Region = "other" },
		func(i *Input) { i.Scope.Environment = "other" },
		func(i *Input) { i.Candidate.PolicyMeaning = "" },
		func(i *Input) { i.Candidate.Source, _ = regression.Scenario("replay") },
		func(i *Input) { i.Candidate.Source, _ = regression.Scenario("new-policy") },
		func(i *Input) {
			editFlow(t, &i.Candidate, func(s *regression.Input) { s.Plan.Revision = "unapproved" })
		},
		func(i *Input) {
			editFlow(t, &i.Candidate, func(s *regression.Input) { s.KnownAt = s.KnownAt.Add(time.Minute) })
		},
		func(i *Input) {
			editFlow(t, &i.Candidate, func(s *regression.Input) { s.Permit.TenantID = "other-scope" })
		},
	} {
		bad := good
		mutate(&bad)
		if got, err := Evaluate(data(t, bad)); err == nil || got.State != "" {
			t.Fatal("invalid input accepted")
		}
	}
	raw := data(t, good)
	for _, b := range [][]byte{
		{0xff}, nil, append(raw, '}'),
		bytes.Replace(raw, []byte(`"mode"`), []byte(`"Mode"`), 1),
		bytes.Replace(raw, []byte(`"mode"`), []byte(`"mode":"synthetic","mode"`), 1),
		bytes.Replace(raw, []byte(`"mode"`), []byte(`"verdict":"allow","mode"`), 1),
	} {
		if _, err := Evaluate(b); err == nil {
			t.Fatal("invalid envelope accepted")
		}
	}
}
