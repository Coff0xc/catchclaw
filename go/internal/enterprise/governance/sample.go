package governance

import (
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
)

//go:embed sample.json
var sample string

//go:embed counterexamples.json
var counterexamples string

func Sample() []byte { return []byte(sample) }

// This identifier was frozen for the five-case synthetic comparison.
// Neither arbitrary plans nor decisions can be issued by this package.
const reducedPlan = "sha256:52f757db2ede2812ea47a387b863fda84b16041b64d970a7f2ad8b1d429172fd"

func smallerGroup(v *regression.Input) {
	const removed = "resolve-en"
	v.Plan.Cases = slices.DeleteFunc(v.Plan.Cases, func(x regression.Case) bool { return x.SampleID == removed })
	v.Observations = slices.DeleteFunc(v.Observations, func(x regression.Observation) bool { return x.SampleID == removed })
	v.Reviews = slices.DeleteFunc(v.Reviews, func(x regression.Review) bool { return x.SampleID == removed })
	v.Permit.PlanDigest = reducedPlan
	for i := range v.Observations {
		v.Observations[i].PlanDigest = reducedPlan
	}
	for i := range v.Reviews {
		v.Reviews[i].PlanDigest = reducedPlan
	}
	for i := range v.Exports {
		x := &v.Exports[i]
		x.PlanDigest = reducedPlan
		x.Log.Summaries = slices.DeleteFunc(x.Log.Summaries, func(s regression.SampleSummary) bool { return s.ID == removed })
	}
}

// Scenario changes only a copy of the pinned synthetic materials. In
// particular, no alternate input receives a new matching signature.
func Scenario(name string) ([]byte, error) {
	if name == "default" {
		return Sample(), nil
	}
	var in Input
	if err := json.Unmarshal(Sample(), &in); err != nil {
		return nil, err
	}
	switch name {
	case "unsigned":
		in.Review = nil
	case "rejected", "scope-change", "actor-change", "premature":
		var variants map[string]*SignedDecision
		if err := json.Unmarshal([]byte(counterexamples), &variants); err != nil {
			return nil, err
		}
		in.Review = variants[name]
	case "expired":
		in.At, in.KnownAt = in.Review.Body.DueAt, in.Review.Body.DueAt
	case "late-review":
		in.At, in.KnownAt = in.Review.Body.IssuedAt, in.Review.Body.IssuedAt
	case "due-change":
		in.Review.Body.DueAt = in.Review.Body.DueAt.Add(time.Minute)
	case "decision-change":
		in.Review.Body.Decision = "reject"
	case "invalid-signature":
		sig := in.Review.Signature
		sig.Value = "A" + sig.Value[1:]
	case "owner-change":
		in.Release.OwnerRef = "new-service-owner"
	case "provider-change":
		in.Release.ProviderRef = "synthetic-provider-b"
	case "purpose-change":
		in.Release.UseRef = "authorized-support-actions"
	case "evidence-change", "group-change", "revoked":
		var v regression.Input
		if err := json.Unmarshal(in.Regression, &v); err != nil {
			return nil, err
		}
		switch name {
		case "evidence-change":
			v.Exports[0].EvidenceRef = "replaced-evaluation"
		case "group-change":
			smallerGroup(&v)
		case "revoked":
			v.Permit.RevokedAt = in.At.Add(-time.Minute)
			v.Permit.RevocationKnownAt = in.KnownAt
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		in.Regression = raw
	case "release-change", "policy-change", "incomplete":
		scenario := map[string]string{"release-change": "new-model", "policy-change": "new-policy", "incomplete": "incomplete"}[name]
		raw, err := regression.Scenario(scenario)
		if err != nil {
			return nil, err
		}
		v, err := regression.Evaluate(raw)
		if err != nil || len(v.Baselines) == 0 {
			return nil, errShape
		}
		in.Regression = raw
		in.Release.BaselineID = v.Baselines[len(v.Baselines)-1].ID
		if name == "release-change" {
			in.Release.ReleaseRef = "office-assistant-18"
		}
	default:
		return nil, errors.New("unknown governance scenario")
	}
	return json.Marshal(in)
}
