package crmreview

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

//go:embed sample.json
var sample []byte

//go:embed drift.json
var drift []byte

// Sample returns the original CRM fixtures with references pinned to the
// CLI plan, verification record and reviewed source contents.
func Sample() []byte { return bytes.Clone(sample) }

// Scenario modifies evidence, never a calculated result or a caller-supplied
// path. All fixtures pass through Evaluate using the same input contract.
func Scenario(name string) ([]byte, error) {
	if name == "recovery" {
		return Sample(), nil
	}
	var in Input
	if err := json.Unmarshal(sample, &in); err != nil {
		return nil, err
	}
	if name != "recurrence" && name != "self_review" {
		in.Review = nil
	}
	switch name {
	case "partial_fix":
		// The migrated analytics deployment unexpectedly retains its update grant.
		err := in.edit("permissions-verify-r18", func(rows []map[string]any) []map[string]any {
			return append(rows, map[string]any{"event_id": "grant-analytics-01update", "observed_at": "2026-12-20T10:04:20Z", "deployment_id": "analytics-01", "resource": "crm:account", "operation": "update", "approval_required": false})
		})
		if err != nil {
			return nil, err
		}
	case "missing_evidence":
		in.Exports = slices.DeleteFunc(in.Exports, func(x Export) bool { return batchID(x) == "verification-business-outcomes-r18" })
	case "business_regression":
		err := in.edit("verification-business-outcomes-r18", func(rows []map[string]any) []map[string]any {
			for _, row := range rows {
				if row["correlation_id"] == "crm-repair-1/aftersales-01/update/valid" {
					row["outcome"] = "no_effect"
				}
			}
			return rows
		})
		if err != nil {
			return nil, err
		}
	case "version_mismatch":
		in.Change.EffectiveRevision = "r99"
	case "self_review":
		in.Review.ReviewerRef = in.Change.ExecutorRef
	case "recurrence":
		in.At = in.VerifyAt.Add(3 * time.Minute)
		in.KnownAt = in.At
		var h struct {
			EndedAt time.Time `json:"ended_at"`
		}
		if err := json.Unmarshal(drift, &h); err != nil {
			return nil, err
		}
		in.Exports = append(in.Exports, Export{AvailableAt: h.EndedAt, Document: drift})
	default:
		return nil, errors.New("unknown synthetic CRM scenario")
	}
	return json.Marshal(in)
}

func batchID(x Export) string {
	var h struct {
		ID string `json:"batch_id"`
	}
	if json.Unmarshal(x.Document, &h) != nil {
		return ""
	}
	return h.ID
}

func (in *Input) edit(id string, transform func([]map[string]any) []map[string]any) error {
	for i, x := range in.Exports {
		if batchID(x) != id {
			continue
		}
		var doc map[string]json.RawMessage
		var rows []map[string]any
		if json.Unmarshal(x.Document, &doc) != nil || json.Unmarshal(doc["records"], &rows) != nil {
			return errors.New("invalid CRM sample records")
		}
		data, err := json.Marshal(transform(rows))
		if err != nil {
			return err
		}
		doc["records"] = data
		in.Exports[i].Document, err = json.Marshal(doc)
		return err
	}
	return errors.New("CRM example batch missing")
}
