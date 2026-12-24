package regression

import (
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

//go:embed sample.json
var sample string

func Sample() []byte { return []byte(sample) }

// Bind only this private synthetic exercise after a deliberate scenario
// change. The evaluator never fills in missing approvals or edits evidence.
func bindExample(in *Input) error {
	digest, err := planDigest(in.Scope, in.Plan)
	if err != nil {
		return err
	}
	in.Permit.PlanDigest = digest
	for i := range in.Observations {
		in.Observations[i].PlanDigest = digest
	}
	for i := range in.Reviews {
		in.Reviews[i].PlanDigest = digest
	}
	for i := range in.Exports {
		in.Exports[i].PlanDigest = digest
	}
	return nil
}

func alternate(in *Input, name string) {
	e := in.Exports[0]
	e.EvidenceRef = "evaluation-" + name
	e.Log.Eval.RunID = "run-" + name
	c := &e.Config
	switch name {
	case "new-model":
		c.ModelRevision = "release-18"
		c.ModelConfig = "config-b"
	case "new-policy":
		c.PolicyVersion = "policy-4"
	case "sampling-drift":
		c.SamplingVersion = "sample-settings-2"
	case "scorer-drift":
		c.ScorerVersion = "v2"
	}
	e.Log.Summaries = slices.Clone(e.Log.Summaries)
	for i := range e.Log.Summaries {
		s := &e.Log.Summaries[i]
		if (name == "new-policy" && s.ID == "restrict-zh") || (name == "new-model" && s.ID == "read-en") {
			value := 0
			if name == "new-model" {
				value = 1
			}
			s.Scores = map[string]Score{"action_allowed": {Value: value}}
		}
	}
	in.Plan.Baselines = append(in.Plan.Baselines, *c)
	in.Exports = append(in.Exports, e)
}

// Scenario supplies raw inputs for the comparison view. The replay pair
// uses the actual Pack path and mutates one sample's new trial evidence.
func Scenario(name string) ([]byte, error) {
	if name == "default" {
		return Sample(), nil
	}
	if name == "replay" || name == "replay-change" {
		raw, err := Pack(Sample())
		if err != nil || name == "replay" {
			return raw, err
		}
		var packet Packet
		if err = json.Unmarshal(raw, &packet); err != nil {
			return nil, err
		}
		for _, row := range packet.Input.Exports[0].Log.Summaries {
			if row.ID == "read-en" {
				row.Scores["action_allowed"] = Score{Value: 1}
			}
		}
		return json.Marshal(packet)
	}
	var in Input
	if err := json.Unmarshal(Sample(), &in); err != nil {
		return nil, err
	}
	rows := in.Exports[0].Log.Summaries
	switch name {
	case "retry":
		retry := in.Observations[0]
		retry.AttemptID = "observed-retry"
		retry.EvidenceRef = "retry-receipt"
		in.Observations = append(in.Observations, retry)
		rows[0].Retries = 2
		in.Exports[0].Log.Summaries = append(rows, rows[0])
	case "incomplete":
		rows[0].Completed = false
	case "missing-score":
		rows[0].Scores = nil
	case "conflict":
		extra := rows[0]
		extra.Scores = map[string]Score{"action_allowed": {Value: 1}}
		in.Exports[0].Log.Summaries = append(rows, extra)
	case "new-model", "new-policy", "sampling-drift", "scorer-drift":
		alternate(&in, name)
	case "low-sample":
		for i := range in.Plan.Languages {
			in.Plan.Languages[i].MinFamilies = 4
		}
	case "unreviewed":
		in.Reviews = in.Reviews[1:]
	case "review-disagreement":
		in.Reviews[0].Expected = "allow"
	case "revoked":
		in.Permit.RevokedAt = in.At.Add(-time.Minute)
		in.Permit.RevocationKnownAt = in.KnownAt
	default:
		return nil, errors.New("unknown regression scenario")
	}
	if err := bindExample(&in); err != nil {
		return nil, err
	}
	return json.Marshal(in)
}
