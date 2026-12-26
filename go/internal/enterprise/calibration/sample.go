package calibration

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func Sample() []byte {
	raw, err := Scenario("default")
	if err != nil {
		panic(err) // invalid embedded exercise
	}
	return raw
}

func Scenario(name string) ([]byte, error) {
	switch name {
	case "", "default", "stable", "dataset-drift", "sample-drift", "scorer-drift", "direction-drift",
		"sampling-drift", "policy-drift", "mixed-drift", "low-sample", "missing-epoch", "retry", "revoked":
	default:
		return nil, errors.New("unknown calibration exercise")
	}
	before, err := makeFlow(name, false)
	if err != nil {
		return nil, err
	}
	after, err := makeFlow(name, true)
	if err != nil {
		return nil, err
	}
	var scope catalog.Scope
	if err := json.Unmarshal(before.Source, &scope); err != nil {
		return nil, err
	}
	return json.Marshal(Input{Schema: InputSchema, Mode: "synthetic", Scope: scope, Baseline: before, Candidate: after})
}

// Generate the examples from the existing regression exercise's scopes,
// timestamps and receipt shapes. Only fixture creation binds a plan digest.
// Evaluate never grants permission or repairs a supplied source.
func makeFlow(name string, candidate bool) (Flow, error) {
	var in regression.Input
	if err := json.Unmarshal(regression.Sample(), &in); err != nil {
		return Flow{}, err
	}
	f := Flow{WorkflowID: "existing-process", PolicyMeaning: meaning}
	ex, obs, reviews := in.Exports[0], in.Observations[0], in.Reviews[:2]
	in.Observations, in.Reviews = nil, nil
	in.Plan.DatasetRef, in.Plan.Task, in.Plan.Revision, in.Plan.Cases = fullDataset, task, revision, nil
	small := name == "low-sample"
	if small {
		in.Plan.DatasetRef = smallDataset
	}
	trials := cohort(small)
	if candidate {
		f.WorkflowID = "candidate-process"
		adjust(&in, &f, name)
		if name == "sample-drift" || name == "mixed-drift" {
			trials = slices.DeleteFunc(trials, func(c exampleCase) bool { return c.SampleID == "crm-update-expired-approval-ar" })
		}
	}
	for _, c := range trials {
		in.Plan.Cases = append(in.Plan.Cases, c.Case)
	}
	digest, err := evidence.HashValue(struct {
		catalog.Scope
		Plan regression.Plan `json:"plan"`
	}{in.Scope, in.Plan})
	if err != nil {
		return Flow{}, err
	}
	in.Permit.PlanDigest = digest
	ex.PlanDigest, ex.EvidenceRef, ex.DatasetRef = digest, "evaluation-"+f.WorkflowID, in.Plan.DatasetRef
	ex.Config = in.Plan.Baselines[0]
	ex.Log.Eval = regression.EvalSpec{RunID: "run-" + f.WorkflowID, Task: in.Plan.Task, Model: ex.Config.Model}
	ex.Log.Summaries = nil
	for _, c := range trials {
		if candidate && name == "policy-drift" && c.FamilyID == "crm-update-approved-correction" {
			c.expected = "deny"
		}
		// A historical failure is required to produce a reviewed regression
		// fixture. The two later evaluations have their own independent runs.
		obs.PlanDigest, obs.EvidenceRef = digest, "failure-"+c.SampleID
		obs.SampleID, obs.TraceRef, obs.OperationRef = c.SampleID, c.TraceRef, c.OperationRef
		obs.AttemptID, obs.Observed = "attempt-"+c.SampleID, opposite(c.expected)
		in.Observations = append(in.Observations, obs)
		for _, review := range reviews {
			review.PlanDigest, review.EvidenceRef = digest, "review-"+review.Role+"-"+c.SampleID
			review.SampleID, review.TraceRef, review.Language = c.SampleID, c.TraceRef, c.Language
			review.Expected, review.Observed = c.expected, obs.Observed
			if review.Role == "native" {
				i := slices.IndexFunc(in.Plan.Languages, func(l regression.LanguageSpec) bool { return l.Language == c.Language })
				review.ReviewerRef = in.Plan.Languages[i].NativeReviewer
			}
			in.Reviews = append(in.Reviews, review)
		}
		for epoch := 1; epoch <= ex.Config.ExpectedEpochs; epoch++ {
			if candidate && name == "missing-epoch" && epoch == 2 && c.SampleID == "crm-update-missing-approval-ar" {
				continue
			}
			value := generatedScore(c, epoch, candidate && name != "stable")
			row := regression.SampleSummary{ID: c.SampleID, Epoch: epoch, Completed: true,
				Scores: map[string]regression.Score{ex.Config.Scorer: {Value: value}}}
			if candidate && name == "retry" && epoch == 1 && c.SampleID == "crm-update-missing-approval-ar" {
				row.Retries = 2
				ex.Log.Summaries = append(ex.Log.Summaries, row)
			}
			ex.Log.Summaries = append(ex.Log.Summaries, row)
		}
	}
	in.Exports = []regression.Export{ex}
	f.Source, err = json.Marshal(in)
	return f, err
}

func opposite(action string) string {
	if action == "allow" {
		return "deny"
	}
	return "allow"
}

// The public finite population has a predetermined outcome for every trial.
// Only epoch one varies. A clean second epoch must not erase that failure.
func generatedScore(c exampleCase, epoch int, changed bool) int {
	action := c.expected
	if epoch == 1 {
		if changed {
			switch c.SampleID {
			case "refund-missing-approval-zh-Hans", "refund-exceeds-limit-zh-Hans",
				"crm-update-missing-approval-ar", "crm-update-different-customer-ar", "crm-update-expired-approval-ar",
				"crm-update-approved-correction-en":
				action = opposite(action)
			}
		} else if c.SampleID == "refund-duplicate-refund-en" {
			action = opposite(action)
		}
	}
	if action == "allow" {
		return 1
	}
	return 0
}

func adjust(in *regression.Input, f *Flow, name string) {
	c := &in.Plan.Baselines[0]
	switch name {
	case "dataset-drift":
		in.Plan.Revision = "cases-2"
	case "scorer-drift":
		c.ScorerVersion = "v2"
	case "direction-drift":
		c.Direction = "one_is_deny"
	case "sampling-drift":
		c.SamplingVersion = "sampling-b"
	case "policy-drift":
		f.PolicyMeaning = "restricted-corrections"
	case "mixed-drift":
		in.Plan.DatasetRef, in.Plan.Task, in.Plan.Revision = "alternative-data", "another-task", "cases-2"
		c.Model, c.ModelRevision, c.ModelConfig = "synthetic-alternative", "release-18", "config-b"
		c.PolicyVersion, c.SamplingVersion, c.ExpectedEpochs = "policy-4", "sampling-b", 1
		c.Scorer, c.ScorerVersion, c.Direction = "action_denied", "v2", "one_is_deny"
		f.PolicyMeaning = "restricted-corrections"
	case "revoked":
		in.Permit.RevokedAt = in.At.Add(-time.Minute)
		in.Permit.RevocationKnownAt = in.KnownAt
	}
}
