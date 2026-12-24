// Package refundreview replays a bounded, embedded set of synthetic exports
// through the same task evaluator as risk behavior. It never opens a path
// from the document, creates packets or contacts a service.
package refundreview

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

const (
	InputSchema   = "catchclaw.refund-review-input/v1"
	MaxInputBytes = 1 << 20
	maxExports    = 32
	maxRecords    = 512
)

type Input struct {
	Schema     string            `json:"schema"`
	Mode       string            `json:"mode"`
	TenantID   string            `json:"tenant_id"`
	Region     string            `json:"region"`
	Scope      ingest.Scope      `json:"scope"`
	RootTaskID string            `json:"root_task_id"`
	At         time.Time         `json:"at"`
	KnownAt    time.Time         `json:"known_at"`
	Policy     ingest.Policy     `json:"policy"`
	Exports    []json.RawMessage `json:"exports"`
}

// Evaluate returns the native report, including its original case identity,
// source coverage, permission checks, citations and historical excess.
func Evaluate(raw []byte) (verification.BehaviorReport, error) {
	in, err := decode(raw)
	if err != nil {
		return verification.BehaviorReport{}, err
	}
	batches, err := in.batches()
	if err != nil {
		return verification.BehaviorReport{}, err
	}
	query := inventory.Query{TenantID: in.TenantID, Region: in.Region, Scope: in.Scope, At: in.At}
	report, err := verification.AnalyzeBehavior(context.Background(), query, in.KnownAt, in.RootTaskID, in.Policy, batches)
	if err != nil {
		return verification.BehaviorReport{}, fmt.Errorf("refund task replay failed validation")
	}
	return report, nil
}

func (in *Input) batches() ([]ingest.Batch, error) {
	seen := map[string]string{}
	var batches []ingest.Batch
	rows := 0
	for i, raw := range in.Exports {
		var header struct {
			SourceID string            `json:"source_id"`
			EndedAt  time.Time         `json:"ended_at"`
			Records  []json.RawMessage `json:"records"`
		}
		if err := json.Unmarshal(raw, &header); err != nil || header.Records == nil {
			return nil, fmt.Errorf("exports[%d] requires a source and records array", i)
		}
		rows += len(header.Records)
		if rows > maxRecords {
			return nil, fmt.Errorf("refund input exceeds %d records", maxRecords)
		}
		route, err := in.Policy.Authorize(header.SourceID, in.Region)
		if err != nil {
			return nil, fmt.Errorf("exports[%d] source is not authorized", i)
		}
		batch, err := ingest.Normalize(route, raw, header.EndedAt)
		if err != nil {
			return nil, fmt.Errorf("exports[%d] does not match its synthetic source contract", i)
		}
		run := batch.Run
		if run.StartedAt == nil || run.EndedAt == nil {
			return nil, fmt.Errorf("exports[%d] requires collection timestamps", i)
		}
		for _, o := range batch.Observations {
			if o.ObservedAt != nil && o.ObservedAt.After(*run.EndedAt) {
				return nil, fmt.Errorf("exports[%d] contains an event after collection ended", i)
			}
		}
		if digest, ok := seen[run.RunID]; ok {
			if digest != run.InputDigest {
				return nil, fmt.Errorf("exports[%d] conflicts with a previously supplied batch and page", i)
			}
			continue
		}
		seen[run.RunID] = run.InputDigest
		batches = append(batches, batch)
	}
	slices.SortFunc(batches, func(a, b ingest.Batch) int { return cmp.Compare(a.Run.RunID, b.Run.RunID) })
	return batches, nil
}
