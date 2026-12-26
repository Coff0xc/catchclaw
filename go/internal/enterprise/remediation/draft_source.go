package remediation

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Only the three registered crmreview.Scenario inputs may be compared.
// A matching tenant, filename or plan is not enough to admit another input.
const (
	draftPlanRef   = "sha256:d8a8fd16342cf1499f6eb3ac8c1b6d1e6aca10f348b02faec6376ad58a5a9043"
	partialSource  = "sha256:5bd78beb09c1a720378901e95674d30f1c0a475b77ab11dfc3ea39e706151f48"
	recoverySource = "sha256:86782170afc74ed8eeb2fdee9504e262e76d6749523abc1a657931a55e80cbcb"
	changedSource  = "sha256:746ca53159e99cf38974abb76123a27569b82c6918036b09bf3c96011cab7eb0"
)

func draftScope() risk.Scope {
	return risk.Scope{TenantID: "demo-eu", Region: "eu-demo", Environment: "prod-sim", Connector: "crm-shared"}
}

func draftTime(minute int) time.Time { return time.Date(2026, 12, 20, 10, minute, 0, 0, time.UTC) }

// Read only the checkpoint material required by the existing Go verifier.
// Tool inputs, business outcomes, approval bodies and review text are not
// copied into a candidate or returned by this comparison.
type draftInput struct {
	Mode     string        `json:"mode"`
	Scope    risk.Scope    `json:"scope"`
	VerifyAt time.Time     `json:"verify_at"`
	Policy   ingest.Policy `json:"policy"`
	Change   struct {
		PlanRef           string    `json:"plan_ref"`
		ChangeID          string    `json:"change_id"`
		ExecutedAt        time.Time `json:"executed_at"`
		EffectiveRevision string    `json:"effective_revision"`
		ExecutorRef       string    `json:"executor_ref"`
	} `json:"change"`
	Exports []struct {
		AvailableAt time.Time       `json:"available_at"`
		Document    json.RawMessage `json:"export"`
	} `json:"exports"`
}

type draftCheckpoint struct {
	source   string
	scenario string
	check    BindingCheck
	missing  BindingCheck
}

func readDraftSource(ctx context.Context, source DraftSource, name, digest string) (draftCheckpoint, error) {
	if err := ctx.Err(); err != nil {
		return draftCheckpoint{}, err
	}
	if source == nil {
		return draftCheckpoint{}, fmt.Errorf("%w (callback)", errDraftSource)
	}
	raw, plan, baseline, err := source(name)
	if err != nil || len(raw) == 0 || len(raw) > 1<<20 || plan.ID != draftPlanRef || plan.Scope != draftScope() {
		return draftCheckpoint{}, fmt.Errorf("%w (scenario)", errDraftSource)
	}
	actual, err := evidence.HashJSON(raw)
	if err != nil || actual != digest {
		return draftCheckpoint{}, fmt.Errorf("%w (digest)", errDraftSource)
	}
	var in draftInput
	if json.Unmarshal(raw, &in) != nil || in.Mode != "synthetic" || in.Scope != plan.Scope || !in.VerifyAt.Equal(draftTime(9)) {
		return draftCheckpoint{}, fmt.Errorf("%w (scope)", errDraftSource)
	}
	q := inventory.Query{TenantID: in.Scope.TenantID, Region: in.Scope.Region, At: in.VerifyAt,
		Scope: ingest.Scope{Environment: in.Scope.Environment, Connector: in.Scope.Connector}}
	var batches []ingest.Batch
	for _, x := range in.Exports {
		var h struct {
			ID string `json:"source_id"`
		}
		if json.Unmarshal(x.Document, &h) != nil {
			return draftCheckpoint{}, fmt.Errorf("%w (export)", errDraftSource)
		}
		if h.ID != "directory" && h.ID != "approved-tasks" && h.ID != "effective-permissions" {
			continue
		}
		route, err := in.Policy.Authorize(h.ID, q.Region)
		if err != nil {
			return draftCheckpoint{}, fmt.Errorf("%w (route)", errDraftSource)
		}
		b, err := ingest.Normalize(route, x.Document, x.AvailableAt)
		if err != nil {
			return draftCheckpoint{}, fmt.Errorf("%w (normalization)", errDraftSource)
		}
		batches = append(batches, b)
	}
	if len(batches) != 6 {
		return draftCheckpoint{}, fmt.Errorf("%w (batch set)", errDraftSource)
	}
	in.Policy.Sources = append(in.Policy.Sources, ingest.Source{ID: "crm-bindings", Schema: BindingSnapshotSchema, Scope: q.Scope, AuthorityRef: "observer:bindings"})
	change := ChangeAnchor{PlanRef: in.Change.PlanRef, ChangeID: in.Change.ChangeID, ExecutedAt: in.Change.ExecutedAt,
		EffectiveRevision: in.Change.EffectiveRevision, ExecutorRef: in.Change.ExecutorRef}
	// This separate frozen observation uses the same three native direct
	// binding rows as the existing binding verification exercise.
	snap := BindingSnapshot{
		Schema: BindingSnapshotSchema, DataClass: "synthetic", Scope: in.Scope, SourceID: "crm-bindings",
		BatchID: "crm-bindings-r18", PlanRef: change.PlanRef, ChangeID: change.ChangeID, EffectiveRevision: "r18", Complete: true,
		ObservedAt: change.ExecutedAt.Add(30 * time.Second), AvailableAt: change.ExecutedAt.Add(time.Minute),
		Bindings: []ObservedBinding{
			{DeploymentID: "support-01", Release: "r17", Binding: "crm:read-only", ObservationID: "b-support"},
			{DeploymentID: "analytics-01", Release: "r17", Binding: "crm:read-only", ObservationID: "b-analytics"},
			{DeploymentID: "aftersales-01", Release: "r17", Binding: "crm:shared-update", ObservationID: "b-aftersales"},
		},
	}
	if name == "partial_fix" {
		snap.Bindings[1].Binding = "crm:shared-update"
	}
	doc, err := json.Marshal(snap)
	if err != nil {
		return draftCheckpoint{}, fmt.Errorf("%w (snapshot)", errDraftSource)
	}
	checked, err := CheckBindings(ctx, plan, baseline, q, in.Policy, batches, change, doc)
	if err != nil {
		return draftCheckpoint{}, fmt.Errorf("%w (binding check)", errDraftSource)
	}
	point := draftCheckpoint{source: actual, scenario: name, check: checked}
	if name == "partial_fix" {
		snap.Bindings = []ObservedBinding{snap.Bindings[0], snap.Bindings[2]}
		doc, err = json.Marshal(snap)
		if err != nil {
			return draftCheckpoint{}, fmt.Errorf("%w (withheld snapshot)", errDraftSource)
		}
		point.missing, err = CheckBindings(ctx, plan, baseline, q, in.Policy, batches, change, doc)
		if err != nil {
			return draftCheckpoint{}, fmt.Errorf("%w (withheld check)", errDraftSource)
		}
	}
	return point, nil
}
