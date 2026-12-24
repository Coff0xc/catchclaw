package usage

import (
	_ "embed"
	"encoding/json"
	"errors"
	"time"
)

//go:embed sample.json
var sample string

// Sample returns a private copy of the complete synthetic review.
func Sample() []byte { return []byte(sample) }

// Scenario varies one aspect of the same replay. The earlier settlement
// cutoff does not remove a row from the supplied synthetic source.
func Scenario(name string) ([]byte, error) {
	if name == "default" || name == "after-settlement" || name == "recovered" {
		return Sample(), nil
	}
	var in Input
	if err := json.Unmarshal(Sample(), &in); err != nil {
		return nil, err
	}
	switch name {
	case "before-settlement":
		in.KnownAt = in.At.Add(10 * time.Minute)
		in.Assets.KnownAt = in.KnownAt
	case "conflict":
		v := in.Bills[2]
		v.AmountMicros++
		v.EvidenceRef = "billing-alt-gen-3"
		in.Bills = append(in.Bills, v)
	case "missing":
		in.Meters = in.Meters[1:]
		in.Calls = in.Calls[:len(in.Calls)-1]
	case "units":
		in.Bills[2].Currency = "EUR"
		in.Bills[3].Unit = "currency_cents"
		in.Meters[0].Unit = "byte"
	case "outage":
		in.Recoveries = []Recovery{}
	case "policy-change":
		in.CurrentPolicy.Version = "review-v3"
		in.CurrentPolicy.Limits["retries"] = 2
		in.CurrentPolicy.Limits["tokens"] = 5000
		delete(in.CurrentPolicy.Limits, "compute_ms")
	default:
		return nil, errors.New("unknown usage scenario")
	}
	return json.Marshal(in)
}
