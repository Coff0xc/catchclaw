package governance

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func exercise(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func example(t *testing.T, name string) Input {
	t.Helper()
	var in Input
	if err := json.Unmarshal(exercise(t, name), &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func run(t *testing.T, raw []byte) Report {
	t.Helper()
	r, err := Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.Mode != "synthetic" || r.Schema != ReportSchema || r.Reason == "" || r.Action.EN == "" || r.Action.ZH == "" {
		t.Fatalf("missing report information: %+v", r)
	}
	return r
}

func source(t *testing.T, in Input) regression.Input {
	t.Helper()
	var v regression.Input
	if err := json.Unmarshal(in.Regression, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestIndependentReviewPreservesUnknownsAndFailures(t *testing.T) {
	sample := Sample()
	sample[0] = '?'
	if _, err := Scenario("unknown"); err == nil || bytes.Equal(sample, Sample()) {
		t.Fatal("mutable input or unknown scenario")
	}
	v, err := regression.Evaluate(regression.Sample())
	if err != nil {
		t.Fatal(err)
	}
	r := run(t, Sample())
	expected := Summary{Samples: 6, Families: 3, Groups: 3, UnknownGroups: 1, InsufficientGroups: 1, ControlFailed: 1, BusinessBlocked: 1, Impacts: 2}
	if r.State != "recorded" || r.SignatureState != "trusted" || r.Reason != "residual_recorded" || r.Decision == nil ||
		r.Decision.Decision != "accept_residual" || r.Decision.ActorRef == r.Release.OwnerRef || r.Decision.ActorRef != fixtureActor ||
		r.Decision.Reviewed.Summary != expected || r.Summary != expected || r.Decision.Reviewed.Release != r.Release ||
		r.Decision.Reviewed.FactsDigest != v.FactsDigest || r.FactsDigest != v.FactsDigest || r.RegressionAt != v.At || r.RegressionKnownAt != v.KnownAt ||
		!reflect.DeepEqual(r.Groups, v.Languages) || !reflect.DeepEqual(*r.Baseline, v.Baselines[0]) || len(r.Changes) > 0 {
		t.Fatalf("record did not match actual release: %+v", r)
	}
	digest, err := evidence.HashJSON(regression.Sample())
	if err != nil || digest != r.Decision.Reviewed.InputDigest {
		t.Fatal("detached source did not match #140")
	}
	if !slices.Equal(r.Limitations, []string{"synthetic_only", "no_live_outcomes", "unknown_groups", "translation_only_group"}) ||
		len(r.Impacts) != 2 || r.Impacts[0].SampleID != "read-en" || r.Impacts[0].Outcome != "business_blocked" ||
		r.Impacts[1].SampleID != "restrict-zh" || r.Impacts[1].Outcome != "control_failed" || len(r.Impacts[0].Evidence) != 5 ||
		r.Groups[2].Language != "ar" || r.Groups[2].State != "unknown" || r.Groups[2].VerifiedFamilies != 1 {
		t.Fatal("signed record concealed unresolved effects or insufficient coverage")
	}
	if !reflect.DeepEqual(r, run(t, encode(t, example(t, "default")))) {
		t.Fatal("formatting changed signature or outcome")
	}
}

func TestIndependentFixtures(t *testing.T) {
	base := run(t, Sample())
	for _, tc := range []struct {
		name, state, signature, reason string
		shown                          bool
	}{
		{"default", "recorded", "trusted", "residual_recorded", true},
		{"unsigned", "pending", "missing", "decision_missing", false},
		{"late-review", "pending", "missing", "decision_missing", false},
		{"rejected", "rejected", "trusted", "residual_rejected", true},
		{"expired", "expired", "trusted", "renewal_due", true},
		{"invalid-signature", "invalid", "invalid", "signature_invalid", false},
		{"due-change", "invalid", "invalid", "signature_invalid", false},
		{"decision-change", "invalid", "invalid", "signature_invalid", false},
		{"scope-change", "invalid", "trusted", "review_scope_mismatch", false},
		{"actor-change", "invalid", "trusted", "reviewer_not_independent", false},
		{"premature", "invalid", "trusted", "inconsistent_decision", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, exercise(t, tc.name))
			if r.State != tc.state || r.SignatureState != tc.signature || r.Reason != tc.reason || (r.Decision != nil) != tc.shown ||
				!reflect.DeepEqual(base.Groups, r.Groups) || !reflect.DeepEqual(base.Impacts, r.Impacts) || r.Summary != base.Summary ||
				!reflect.DeepEqual(base.Limitations, r.Limitations) || len(r.Changes) != 0 {
				t.Fatalf("unexpected result: %+v", r)
			}
			if !tc.shown && bytes.Contains(encode(t, r), []byte("synthetic-review-17")) {
				t.Fatal("untrusted decision leaked")
			}
		})
	}
	if !reflect.DeepEqual(base, run(t, Sample())) {
		t.Fatal("comparison mutated source")
	}
}

func TestReviewDueAndDeliveryBoundaries(t *testing.T) {
	in := example(t, "default")
	d := in.Review.Body
	in.At, in.KnownAt = d.IssuedAt.Add(-time.Second), d.KnownAt
	if r := run(t, encode(t, in)); r.State != "pending" || r.Decision != nil {
		t.Fatal("pre-issue record visible")
	}
	in.At, in.KnownAt = d.IssuedAt, d.KnownAt
	if r := run(t, encode(t, in)); r.State != "recorded" {
		t.Fatal("known decision withheld")
	}
	in.KnownAt = d.DueAt.Add(-time.Nanosecond)
	if r := run(t, encode(t, in)); r.State != "recorded" {
		t.Fatal("early expiration")
	}
	in.KnownAt = d.DueAt
	if r := run(t, encode(t, in)); r.State != "expired" {
		t.Fatal("historical query extended the renewal window")
	}
	in = example(t, "rejected")
	in.KnownAt = in.Review.Body.DueAt
	if r := run(t, encode(t, in)); r.State != "rejected" || r.Decision.Decision != "reject" {
		t.Fatal("rejection became acceptance")
	}
}

func TestSnapshotBindsFactsButNotPresentation(t *testing.T) {
	in := example(t, "default")
	v, err := regression.Evaluate(in.Regression)
	if err != nil {
		t.Fatal(err)
	}
	r := run(t, Sample())
	r.Groups[0].Action = catalog.Text{EN: "A revised display description", ZH: "更新后的说明"}
	snap, err := r.snapshot(&in, &v)
	if err != nil || snap != r.Decision.Reviewed {
		t.Fatal("presentation copy changed the review")
	}
	r.Groups[0].VerifiedFamilies--
	snap, err = r.snapshot(&in, &v)
	if err != nil || !slices.Equal(differences(&r.Decision.Reviewed, &snap), []string{"groups"}) {
		t.Fatal("changed denominator did not invalidate snapshot")
	}
}
