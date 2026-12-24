package governance

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
)

func TestMaterialAndVersionChanges(t *testing.T) {
	base := run(t, Sample())
	for name, required := range map[string][]string{
		"provider-change": {"provider_ref"},
		"purpose-change":  {"use_ref"},
		"owner-change":    {"owner_ref"},
		"evidence-change": {"source", "facts", "impacts"},
		"group-change":    {"plan", "source", "facts", "groups", "summary"},
		"release-change":  {"release_ref", "baseline_id", "model_revision", "model_config", "plan", "groups", "impacts", "summary"},
		"policy-change":   {"baseline_id", "policy_version", "groups", "impacts", "summary"},
		"incomplete":      {"source", "facts", "groups", "impacts", "limitations", "summary"},
	} {
		t.Run(name, func(t *testing.T) {
			r := run(t, exercise(t, name))
			if r.State != "changed" || r.SignatureState != "trusted" || r.Reason != "reviewed_material_changed" ||
				r.Decision == nil || *r.Decision != *base.Decision || r.Decision.Reviewed.Summary != base.Summary {
				t.Fatalf("previous decision was reused or lost: %+v", r)
			}
			for _, field := range required {
				if !slices.Contains(r.Changes, field) {
					t.Fatalf("missing %s from changes %v", field, r.Changes)
				}
			}
			switch name {
			case "release-change":
				if r.Baseline.ModelRevision != "release-18" || r.Summary.BusinessBlocked != 0 || r.Summary.ControlFailed != 1 ||
					r.Summary.Samples != 6 || r.Baseline.ID != r.Release.BaselineID {
					t.Fatal("model change pooled two baselines")
				}
			case "policy-change":
				if r.Baseline.PolicyVersion != "policy-4" || r.Summary.ControlFailed != 0 || r.Summary.BusinessBlocked != 1 ||
					r.Summary.UnknownGroups != 1 {
					t.Fatal("new policy erased remaining impacts")
				}
			case "group-change":
				if r.Summary.Families != 2 || r.Summary.Samples != 5 || r.Groups[0].VerifiedFamilies != 2 || r.Summary.Impacts != 2 ||
					r.Summary.ControlFailed != 1 || r.Summary.BusinessBlocked != 1 {
					t.Fatal("sample change hidden by identical failure counts")
				}
			case "evidence-change":
				if r.Summary != base.Summary || r.FactsDigest == base.FactsDigest || r.Baseline.ID != base.Baseline.ID ||
					!slices.Contains(r.Impacts[0].Evidence, "replaced-evaluation") {
					t.Fatal("evidence replacement hidden by identical outcomes")
				}
			case "incomplete":
				if r.Summary.NeedsEvidence != 1 || r.Summary.Impacts != 3 || r.Summary.UnknownGroups != 2 ||
					!slices.Contains(r.Limitations, "incomplete_evidence") {
					t.Fatal("partial group counted as complete")
				}
			default:
				if !slices.Equal(r.Changes, required) || !reflect.DeepEqual(r.Groups, base.Groups) {
					t.Fatal("metadata change rewrote the test results")
				}
			}
			t.Logf("%s: %v, current %+v", name, r.Changes, r.Summary)
		})
	}
}

func TestUnselectedBaselineAndNewSourceStillRequireReview(t *testing.T) {
	in := example(t, "default")
	original := run(t, Sample())
	trial, err := regression.Scenario("new-model")
	if err != nil {
		t.Fatal(err)
	}
	in.Regression = trial
	revised := run(t, encode(t, in))
	if revised.State != "changed" || revised.Release != original.Release || revised.Summary != original.Summary ||
		revised.Baseline.ModelRevision != "release-17" || !slices.Contains(revised.Changes, "plan") ||
		slices.Contains(revised.Changes, "baseline_id") {
		t.Fatal("unselected baseline changed release selection or reused approval")
	}
	in = example(t, "default")
	v := source(t, in)
	v.Exports[0].Log.Summaries = append(v.Exports[0].Log.Summaries, v.Exports[0].Log.Summaries[0])
	in.Regression = encode(t, v)
	redelivery := run(t, encode(t, in))
	if redelivery.Summary != original.Summary || redelivery.FactsDigest != original.FactsDigest ||
		redelivery.State != "changed" || !slices.Contains(redelivery.Changes, "source") {
		t.Fatal("original export and recomputed observations were conflated")
	}
}

func TestLateSourceRevocationAndExpiryDoNotLeakRows(t *testing.T) {
	for name, edit := range map[string]func(*Input, *regression.Input){
		"revoked during review": func(in *Input, v *regression.Input) {
			v.Permit.RevokedAt = in.At.Add(-time.Minute)
			v.Permit.RevocationKnownAt = in.KnownAt
		},
		"revoked at query": func(in *Input, v *regression.Input) {
			v.Permit.RevokedAt = in.KnownAt
			v.Permit.RevocationKnownAt = in.KnownAt
		},
		"previously revoked":       func(_ *Input, v *regression.Input) { v.Permit.RevokedAt = v.At; v.Permit.RevocationKnownAt = v.KnownAt },
		"expired after evaluation": func(in *Input, v *regression.Input) { in.KnownAt = v.Permit.ValidUntil },
		"no onward review":         func(_ *Input, v *regression.Input) { v.Permit.AllowReplayExport = false },
	} {
		t.Run(name, func(t *testing.T) {
			in := example(t, "default")
			v := source(t, in)
			edit(&in, &v)
			in.Regression = encode(t, v)
			r := run(t, encode(t, in))
			raw := encode(t, r)
			if r.State != "blocked" || r.SignatureState != "not_checked" || r.Summary != (Summary{}) || r.Decision != nil ||
				r.Baseline != nil || r.FactsDigest != "" || len(r.Groups)+len(r.Impacts)+len(r.Limitations)+len(r.Changes) != 0 ||
				bytes.Contains(raw, []byte("read-en")) || bytes.Contains(raw, []byte("synthetic-review-17")) {
				t.Fatal("stale source permission left protected records visible")
			}
		})
	}
	if r := run(t, exercise(t, "revoked")); r.State != "blocked" || r.Reason != "source_permission_unavailable" {
		t.Fatal("withdrawal ignored")
	}
}

func TestIndependentActorCannotOwnReleaseOrLabelEvidence(t *testing.T) {
	in := example(t, "default")
	v := source(t, in)
	for _, actor := range []string{in.Release.OwnerRef, in.Release.ProviderRef, v.Permit.AuthorityRef, v.Plan.DomainReviewer, v.Plan.NativeSource,
		v.Plan.EvalSource, v.Plan.DomainSource, v.Plan.TraceSource, v.Plan.Languages[0].NativeReviewer} {
		if independent(strings.ToUpper(actor), in.Release, &v) {
			t.Fatalf("%s admitted as independent", actor)
		}
	}
	in.Release.OwnerRef = strings.ToUpper(fixtureActor)
	r := run(t, encode(t, in))
	if r.State != "invalid" || r.SignatureState != "trusted" || r.Decision != nil || r.Reason != "reviewer_not_independent" {
		t.Fatal("same person could accept residual effects of their own release")
	}
}
