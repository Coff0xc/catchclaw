package verification

import (
	"context"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

func AssessSnapshot(ctx context.Context, query inventory.Query, sources []ingest.Source, batches []ingest.Batch) (inventory.Snapshot, exposure.Report, error) {
	catalog, err := inventory.At(query, sources, batches)
	if err != nil {
		return catalog, exposure.Report{}, err
	}
	report, err := exposure.Assess(ctx, catalog, sources, batches, nil)
	return catalog, report, err
}

// EvaluateSnapshot checks a reproduced plan against independent source facts.
// It leaves closure and case persistence to its caller.
func EvaluateSnapshot(ctx context.Context, plan remediation.Plan, change ChangeReceipt, current risk.Case,
	query inventory.Query, sources []ingest.Source, batches []ingest.Batch) (Record, error) {
	catalog, config, err := AssessSnapshot(ctx, query, sources, batches)
	if err != nil {
		return Record{}, err
	}
	activity, err := Correlate(catalog, config, sources, batches)
	if err != nil {
		return Record{}, err
	}
	return Evaluate(plan, change, current, catalog, config, activity, batches)
}
