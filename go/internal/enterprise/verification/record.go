package verification

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const RecordSchema = "catchclaw.verification-record/v1"

type ChangeReceipt struct {
	Schema            string     `json:"schema"`
	Scope             risk.Scope `json:"scope"`
	PlanRef           string     `json:"plan_ref"`
	ChangeID          string     `json:"change_id"`
	EffectiveRevision string     `json:"effective_revision"`
	ExecutedAt        time.Time  `json:"executed_at"`
	ExecutorRef       string     `json:"executor_ref"`
}

type Record struct {
	Schema       string               `json:"schema"`
	ID           string               `json:"verification_id,omitempty"`
	Scope        risk.Scope           `json:"scope"`
	CaseID       string               `json:"case_id"`
	Round        uint64               `json:"round"`
	PlanRevision uint64               `json:"plan_case_revision"`
	Change       ChangeReceipt        `json:"change"`
	At           time.Time            `json:"at"`
	Observed     exposure.TableStatus `json:"observed_permissions"`
	ReadbackAt   *time.Time           `json:"readback_at,omitempty"`
	Readback     []DeploymentCheck    `json:"readback"`
	Probes       []ProbeCheck         `json:"probes"`
	Decision     string               `json:"decision"`
}

type DeploymentCheck struct {
	DeploymentID    string `json:"deployment_id"`
	ExpectedRelease string `json:"expected_release"`
	ObservedRelease string `json:"observed_release,omitempty"`
	Claim
}

type ProbeCheck struct {
	CorrelationID string `json:"correlation_id"`
	DeploymentID  string `json:"deployment_id"`
	Operation     string `json:"operation"`
	Approval      string `json:"approval"`
	Expected      string `json:"expected"`
	Claim
}

// Evaluate independently checks the effective snapshot and the results of
// version-bound synthetic probes. The plan must be recomputed from its baseline.
func Evaluate(plan remediation.Plan, change ChangeReceipt, c risk.Case, catalog inventory.Snapshot, config exposure.Report, activity ActivityReport, batches []ingest.Batch) (Record, error) {
	if change.Schema != "catchclaw.change-receipt/v1" || change.Scope != c.Scope || change.PlanRef != plan.ID ||
		strings.TrimSpace(change.ExecutorRef) == "" || strings.TrimSpace(change.ChangeID) == "" || strings.TrimSpace(change.EffectiveRevision) == "" ||
		change.EffectiveRevision == plan.Effective.SourceRevision || !change.ExecutedAt.After(plan.At) ||
		!change.ExecutedAt.Before(plan.Template.ReviewExpiresAt) || change.ExecutedAt.After(catalog.At) {
		return Record{}, fmt.Errorf("change receipt must bind this plan to a new effective version and an execution time within its review window")
	}
	if plan.Scope != c.Scope || plan.CaseID != c.ID || risk.ScopeFor(inventory.Query{TenantID: catalog.TenantID, Region: catalog.Region, Scope: catalog.Scope}) != c.Scope ||
		activity.Scope != catalog.Scope || activity.TenantID != catalog.TenantID || activity.Region != catalog.Region ||
		!catalog.At.Equal(config.At) || !catalog.At.Equal(activity.At) {
		return Record{}, fmt.Errorf("verification inputs must share the same case scope and assessment cutoff")
	}
	index := slices.IndexFunc(plan.Alternatives, func(a remediation.Alternative) bool {
		return a.Strategy == "split_by_task" && a.Status == "ready_for_review"
	})
	if index < 0 {
		return Record{}, fmt.Errorf("a reviewable split-by-task plan is required")
	}
	alt := plan.Alternatives[index]
	change.ExecutedAt = change.ExecutedAt.UTC()
	record := Record{Schema: RecordSchema, Scope: c.Scope, CaseID: c.ID, Round: c.RoundNumber(), PlanRevision: plan.CaseRevision,
		Change: change, At: catalog.At, Observed: config.Effective}
	checks := newChecks(plan, change, alt, catalog, config, activity, batches)
	record.ReadbackAt = checks.readbackAt
	for _, target := range plan.Template.Targets {
		record.Readback = append(record.Readback, checks.deployment(target))
	}
	for _, requirement := range alt.Checks {
		record.Probes = append(record.Probes, checks.probe(requirement, requirement.Approval))
		if requirement.Operation == "update" && requirement.Approval == "absent" && !checks.migrated[requirement.DeploymentID] && requirement.Expected == "deny" {
			for _, approval := range []string{"expired", "late", "wrong_object"} {
				record.Probes = append(record.Probes, checks.probe(requirement, approval))
			}
		}
	}
	record.Decision = record.result()
	var err error
	record.ID, err = record.digest()
	return record, err
}

func (r Record) Validate() error {
	digest, err := r.digest()
	if err != nil || r.Schema != RecordSchema || !r.Scope.Valid() || !evidence.IsHash(r.CaseID) || !evidence.IsHash(r.Change.PlanRef) ||
		r.Round == 0 || r.PlanRevision == 0 || r.At.IsZero() || r.Change.Scope != r.Scope || r.Change.ExecutorRef == "" ||
		len(r.Readback) == 0 || len(r.Probes) == 0 || r.Decision != r.result() || r.ID != digest {
		return fmt.Errorf("invalid verification record")
	}
	if r.Decision == "ready_to_close" && (r.ReadbackAt == nil || r.ReadbackAt.Before(r.Change.ExecutedAt) || r.ReadbackAt.After(r.At) ||
		r.Observed.State != "complete" || r.Observed.SourceRevision != r.Change.EffectiveRevision || !evidence.IsHash(r.Observed.RunID)) {
		return fmt.Errorf("verification recommendation requires a matching effective readback")
	}
	return nil
}

func (r Record) digest() (string, error) {
	r.ID = ""
	return evidence.HashValue(r)
}

func (r Record) result() string {
	decision := "ready_to_close"
	for _, item := range r.Readback {
		if item.State == "failed" {
			return "failed"
		}
		if item.State != "passed" {
			decision = "needs_evidence"
		}
	}
	for _, item := range r.Probes {
		if item.State == "failed" {
			return "failed"
		}
		if item.State != "passed" {
			decision = "needs_evidence"
		}
	}
	return decision
}

func probeID(changeID, deployment, operation, approval string) string {
	return url.PathEscape(changeID) + "/" + url.PathEscape(deployment) + "/" + operation + "/" + approval
}
