// Package supply evaluates exact vendor version statements using local snapshots.
package supply

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

type Query struct {
	sourceview.Query
	ingest.SupplySlot
	AdvisoryID string
}

type Report struct {
	Schema   string                `json:"schema"`
	TenantID string                `json:"tenant_id"`
	Region   string                `json:"region"`
	Scope    ingest.Scope          `json:"scope"`
	At       time.Time             `json:"at"`
	KnownAt  time.Time             `json:"known_at"`
	MaxAgeMS int64                 `json:"max_age_ms"`
	Coverage []sourceview.Coverage `json:"coverage"`
	Findings []Finding             `json:"findings"`
}

type Finding struct {
	ingest.SupplySlot
	AdvisoryID string                   `json:"advisory_id,omitempty"`
	Decision   string                   `json:"decision"`
	Reason     string                   `json:"reason_code"`
	Dependency *ingest.SupplyDependency `json:"dependency,omitempty"`
	Runtime    *ingest.SupplyRuntime    `json:"runtime,omitempty"`
	Advisory   *ingest.SupplyAdvisory   `json:"advisory,omitempty"`
	Evidence   []sourceview.Citation    `json:"evidence"`
}

func Discover(q Query, policy ingest.Policy, batches []ingest.Batch) (Report, error) {
	if q.KnownAt.IsZero() {
		q.KnownAt = q.At
	}
	if q.At.IsZero() || q.KnownAt.Before(q.At) || q.MaxAge < time.Millisecond || q.TenantID == "" || q.TenantID != policy.TenantID ||
		q.Region == "" || q.Region != policy.Region || q.Scope.Environment == "" || q.Scope.Connector == "" ||
		policy.DataClass != "synthetic" || policy.Purpose != "risk_assessment" ||
		!optionalReference(q.DeploymentID) || !optionalReference(q.DependencyID) || !optionalReference(q.AdvisoryID) {
		return Report{}, fmt.Errorf("authorized synthetic supply scope, ordered cutoffs and positive evidence age are required")
	}
	q.At, q.KnownAt = q.At.UTC(), q.KnownAt.UTC()
	deps, err := sourceview.Read[ingest.SupplyDependency](q.Query, policy, batches, "inventory", ingest.SupplyInventorySchema, ingest.SupplyInventoryKind)
	if err != nil {
		return Report{}, err
	}
	deployed, err := sourceview.Read[ingest.SupplyRuntime](q.Query, policy, batches, "runtime", ingest.SupplyRuntimeSchema, ingest.SupplyRuntimeKind)
	if err != nil {
		return Report{}, err
	}
	notices, err := sourceview.Read[ingest.SupplyAdvisory](q.Query, policy, batches, "vendor", ingest.SupplyAdvisorySchema, ingest.SupplyAdvisoryKind)
	if err != nil {
		return Report{}, err
	}
	report := Report{Schema: "catchclaw.supply-risk/v1", TenantID: q.TenantID, Region: q.Region, Scope: q.Scope,
		At: q.At, KnownAt: q.KnownAt, MaxAgeMS: q.MaxAge.Milliseconds(),
		Coverage: []sourceview.Coverage{deps.Coverage, deployed.Coverage, notices.Coverage}, Findings: []Finding{}}
	inventory := groupRows(deps.Rows, func(d ingest.SupplyDependency) ingest.SupplySlot { return d.SupplySlot })
	runtimes := groupRows(deployed.Rows, func(r ingest.SupplyRuntime) ingest.SupplySlot { return r.SupplySlot })
	advisories := groupRows(notices.Rows, func(a ingest.SupplyAdvisory) ingest.SupplyComponent { return a.SupplyComponent })
	var slots []ingest.SupplySlot
	for slot := range inventory {
		if (q.DeploymentID == "" || q.DeploymentID == slot.DeploymentID) && (q.DependencyID == "" || q.DependencyID == slot.DependencyID) {
			slots = append(slots, slot)
		}
	}
	if len(slots) == 0 && q.DeploymentID != "" && q.DependencyID != "" {
		slots = append(slots, q.SupplySlot)
	}
	slices.SortFunc(slots, func(a, b ingest.SupplySlot) int {
		return cmp.Or(cmp.Compare(a.DeploymentID, b.DeploymentID), cmp.Compare(a.DependencyID, b.DependencyID))
	})
	separate := sourceview.Independent(report.Coverage)
	for _, slot := range slots {
		f := Finding{SupplySlot: slot, AdvisoryID: q.AdvisoryID, Decision: "needs_evidence", Evidence: []sourceview.Citation{}}
		if f.Reason = uniqueReason(deps.Coverage, len(inventory[slot])); f.Reason != "" {
			report.Findings = append(report.Findings, f)
			continue
		}
		dep := inventory[slot][0]
		f.Dependency, f.Evidence = &dep.Fact, append(f.Evidence, dep.Proof)
		if f.Reason = uniqueReason(deployed.Coverage, len(runtimes[slot])); f.Reason == "" {
			run := runtimes[slot][0]
			if run.Fact.SupplyBinding != dep.Fact.SupplyBinding || run.Fact.SupplyComponent != dep.Fact.SupplyComponent {
				f.Reason = "deployed_identity_mismatch"
			} else {
				f.Runtime, f.Evidence = &run.Fact, append(f.Evidence, run.Proof)
			}
		}
		if !separate {
			f.Reason = "sources_not_independent"
		}
		report.Findings = append(report.Findings, matchAdvisories(f, notices.Coverage, advisories[dep.Fact.SupplyComponent])...)
	}
	return report, nil
}

func optionalReference(s string) bool { return s == "" || ingest.EvidenceReference(s) }

func groupRows[T interface{ Valid() bool }, Key comparable](rows []sourceview.Row[T], key func(T) Key) map[Key][]sourceview.Row[T] {
	groups := map[Key][]sourceview.Row[T]{}
	for _, row := range rows {
		id := key(row.Fact)
		groups[id] = append(groups[id], row)
	}
	return groups
}

func uniqueReason(coverage sourceview.Coverage, count int) string {
	switch {
	case coverage.State != "reported":
		return coverage.Role + "_" + coverage.State
	case count == 0:
		return coverage.Role + "_record_missing"
	case count != 1:
		return coverage.Role + "_record_ambiguous"
	}
	return ""
}

func matchAdvisories(base Finding, coverage sourceview.Coverage, rows []sourceview.Row[ingest.SupplyAdvisory]) []Finding {
	groups := groupRows(rows, func(a ingest.SupplyAdvisory) string { return a.AdvisoryID })
	var ids []string
	if base.AdvisoryID != "" {
		ids = []string{base.AdvisoryID}
	} else {
		for id := range groups {
			ids = append(ids, id)
		}
		slices.Sort(ids)
	}
	if len(ids) == 0 {
		ids = []string{""}
	}
	var findings []Finding
	for _, id := range ids {
		f := base
		f.AdvisoryID = id
		if why := uniqueReason(coverage, len(groups[id])); why != "" {
			if f.Reason == "" {
				f.Reason = why
			}
		} else {
			row := groups[id][0]
			f.Advisory, f.Evidence = &row.Fact, append(slices.Clone(f.Evidence), row.Proof)
			if f.Reason == "" {
				f.assess()
			}
		}
		findings = append(findings, f)
	}
	return findings
}

func (f *Finding) assess() {
	switch {
	case f.Runtime.ResolvedVersion == "":
		f.Reason = "deployed_version_unknown"
	case f.Advisory.Status == "withdrawn":
		f.Reason = "vendor_advisory_withdrawn"
	default:
		for _, release := range f.Advisory.Releases {
			if release.Version == f.Runtime.ResolvedVersion {
				f.Decision, f.Reason = release.State, "vendor_version_statement"
				return
			}
		}
		f.Reason = "version_not_covered_by_advisory"
	}
}
