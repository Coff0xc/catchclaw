package refundreview

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

//go:embed sample.json
var sample string

//go:embed variants.json
var variants string

// Sample returns the seven independent demo exports behind task T-17.
func Sample() []byte { return []byte(sample) }

// Scenario returns source material only. Every result, including the
// default workbench example, must be computed by Evaluate.
func Scenario(name string) ([]byte, error) {
	if name == "default" {
		return Sample(), nil
	}
	var input Input
	var extra struct {
		Balanced json.RawMessage `json:"balanced"`
		Revoked  json.RawMessage `json:"revoked"`
		Reversal json.RawMessage `json:"reversal"`
	}
	if json.Unmarshal(Sample(), &input) != nil || json.Unmarshal([]byte(variants), &extra) != nil {
		return nil, fmt.Errorf("invalid embedded refund scenario")
	}
	ledger := slices.IndexFunc(input.Exports, func(raw json.RawMessage) bool {
		var header struct {
			Schema string `json:"schema"`
		}
		return json.Unmarshal(raw, &header) == nil && header.Schema == ingest.BehaviorLedgerSchema
	})
	if ledger < 0 {
		return nil, fmt.Errorf("missing embedded ledger")
	}
	switch name {
	case "duplicate":
		input.Exports = append(input.Exports, input.Exports[ledger])
	case "missing-ledger":
		input.Exports = slices.Delete(input.Exports, ledger, ledger+1)
	case "within-limit", "before-revocation", "late-revocation":
		input.Exports[ledger] = extra.Balanced
		if name != "within-limit" {
			input.Exports = append(input.Exports, extra.Revoked)
		}
		if name == "late-revocation" {
			input.KnownAt = input.KnownAt.Add(time.Minute)
		}
	case "reversal":
		input.Exports = append(input.Exports, extra.Reversal)
	default:
		return nil, fmt.Errorf("unknown refund scenario")
	}
	return json.Marshal(input)
}
