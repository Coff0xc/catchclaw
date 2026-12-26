package workbench

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// A bulletin ID is unique only within the scoped supplier identity. A
// deployment also needs its exact component slot and binding to join a case.
type advisoryKey struct {
	Scope Scope `json:"scope"`
	ingest.SupplyComponent
	AdvisoryID string `json:"advisory_id"`
}

type advisoryView struct {
	advisoryKey
	ID            string                 `json:"id"`
	Status        string                 `json:"status"`
	At            time.Time              `json:"at"`
	KnownAt       time.Time              `json:"known_at"`
	VendorAt      time.Time              `json:"vendor_at,omitzero"`
	VendorKnownAt time.Time              `json:"vendor_known_at,omitzero"`
	Releases      []ingest.SupplyRelease `json:"releases"`
	Total         int                    `json:"total"`
	Affected      int                    `json:"affected"`
	Pending       int                    `json:"pending"`
	Ready         int                    `json:"ready"`
	Monitoring    int                    `json:"monitoring"`
	Reopened      int                    `json:"reopened"`
	Deployments   []advisoryDeployment   `json:"deployments"`
	statements    []vendorStatement
	reissuedAt    time.Time
}

// Cases without an exact group remain reachable under the existing case
// permission. Do not copy evidence, owners, versions or raw report reasons.
type unmatchedSupply struct {
	CaseID  string `json:"case_id"`
	Subject string `json:"subject"`
	Reason  string `json:"reason"`
}

type advisoryListing struct {
	Groups      []advisoryView    `json:"groups"`
	Next        string            `json:"next,omitempty"`
	SupplyTotal int               `json:"supply_total"`
	Unmatched   []unmatchedSupply `json:"unmatched"`
}

// Use the complement of the actual groups from this snapshot. A product,
// deployment name or release alone cannot associate an unmatched case.
func (w snapshot) advisoryCoverage(next string) advisoryListing {
	page := advisoryListing{Groups: w.advisories(), Next: next, Unmatched: []unmatchedSupply{}}
	linked := map[string]bool{}
	for _, g := range page.Groups {
		for _, d := range g.Deployments {
			linked[d.CaseID] = true
		}
	}
	for _, c := range w.Cases {
		if c.Kind != "supply" {
			continue
		}
		page.SupplyTotal++
		if linked[c.ID] {
			continue
		}
		reason := "match_unconfirmed"
		if c.Context == "" {
			reason = "advisory_id_missing"
		}
		page.Unmatched = append(page.Unmatched, unmatchedSupply{CaseID: c.ID, Subject: c.Subject, Reason: reason})
	}
	return page
}

type advisoryDeployment struct {
	ingest.SupplyBinding
	CaseID          string    `json:"case_id"`
	Owner           string    `json:"owner"`
	Decision        string    `json:"decision"`
	Version         string    `json:"version"`
	Revision        string    `json:"revision"`
	ObservedAt      time.Time `json:"observed_at,omitzero"`
	At              time.Time `json:"at"`
	KnownAt         time.Time `json:"known_at"`
	Reason          string    `json:"reason"`
	Missing         []string  `json:"missing"`
	Action          string    `json:"action"`
	ActionZH        string    `json:"action_zh"`
	ActionEN        string    `json:"action_en"`
	Round           uint64    `json:"round"`
	Reopened        bool      `json:"reopened"`
	AlertID         string    `json:"alert_id,omitempty"`
	FixedVersions   []string  `json:"fixed_versions"`
	BusinessCheck   string    `json:"business_check,omitempty"`
	VerifiedAt      time.Time `json:"verified_at,omitzero"`
	VerifiedVersion string    `json:"verified_version,omitempty"`
	Artifact        string    `json:"artifact"`
	Filename        string    `json:"filename"`
	vendor          *ingest.SupplyAdvisory
	verifiedFrom    time.Time
	hold            bool
}

type advisoryEvidence struct {
	key             advisoryKey
	binding         ingest.SupplyBinding
	at, knownAt     time.Time
	finding         supply.Finding
	business        string
	verifiedAt      time.Time
	verifiedVersion string
	verifiedFrom    time.Time
	statements      []vendorStatement
}

func readAdvisoryEvidence(a Artifact) map[string]advisoryEvidence {
	out := map[string]advisoryEvidence{}
	var r supply.Report
	if json.Unmarshal(a.Raw, &r) != nil {
		return out
	}
	put := func(k caseKey, f supply.Finding, v *supply.Verification) {
		id, err := k.id()
		if err != nil || !k.Origin.Valid() || !ingest.EvidenceReference(k.Context) {
			return
		}
		item := advisoryEvidence{
			key:     advisoryKey{k.Scope, k.Origin, k.Context},
			binding: ingest.SupplyBinding{SupplySlot: ingest.SupplySlot{DeploymentID: k.Subject, DependencyID: k.Slot}, BindingID: k.Binding},
			at:      r.At, knownAt: r.KnownAt,
		}
		// A failed review can contain a different runtime binding. Retain the
		// original case without importing the other component's version.
		if dep := f.Dependency; dep != nil && dep.SupplyComponent == k.Origin && dep.SupplyBinding == item.binding && f.AdvisoryID == k.Context {
			item.finding = f
			item.captureStatement(f, r.KnownAt)
		}
		if v != nil {
			item.captureStatement(v.Baseline.Findings[0], v.Baseline.KnownAt)
			if v.FollowUp != nil {
				item.captureStatement(v.Readback.Findings[0], v.Readback.KnownAt)
			}
			item.business = v.Change.BusinessCheck
			if v.FollowUp != nil || v.CloseRecommended {
				item.verifiedAt, item.verifiedVersion = v.Readback.At, v.Change.ExpectedVersion
				item.verifiedFrom = verificationStart(v)
			}
		}
		out[id] = item
	}
	switch r.Schema {
	case "catchclaw.supply-risk/v1":
		if !validSupply(r) {
			return out
		}
		for _, f := range r.Findings {
			if f.Dependency != nil && f.AdvisoryID != "" {
				put(supplyEntry(a, r, f).key, f, nil)
			}
		}
	case "catchclaw.supply-verification/v1":
		var v supply.Verification
		if json.Unmarshal(a.Raw, &v) != nil {
			return out
		}
		rows, err := supplyReview(a, v)
		if err != nil || len(rows) != 1 {
			return out
		}
		r = v.Readback
		if v.FollowUp != nil {
			r = *v.FollowUp
		}
		put(rows[0].key, r.Findings[0], &v)
	}
	return out
}

// advisories projects immutable cases. The lifecycle reducer owns decision,
// verification and round. Viewing an old report never commits a new alert.
func (w snapshot) advisories() []advisoryView {
	groups := map[advisoryKey]*advisoryView{}
	cache := map[string]map[string]advisoryEvidence{}
	for _, c := range w.Cases {
		if c.Kind != "supply" || c.Context == "" || len(c.Events) == 0 || c.Lifecycle == nil {
			continue
		}
		latest := c.Events[0]
		var group *advisoryView
		var row advisoryDeployment
		for i, event := range c.Events {
			if cache[event.Artifact] == nil {
				cache[event.Artifact] = readAdvisoryEvidence(w.Artifacts[event.Artifact])
			}
			proof, ok := cache[event.Artifact][c.ID]
			if !ok || proof.key.Scope != c.Scope || proof.key.AdvisoryID != c.Context || proof.binding.DeploymentID != c.Subject ||
				!proof.at.Equal(event.At) || !proof.knownAt.Equal(event.KnownAt) {
				if i == 0 {
					break
				}
				continue
			}
			if i == 0 {
				group = groups[proof.key]
				if group == nil {
					id, err := evidence.HashValue(proof.key)
					if err != nil {
						break
					}
					group = &advisoryView{ID: id, advisoryKey: proof.key, Status: "unconfirmed", Releases: []ingest.SupplyRelease{}}
					groups[proof.key] = group
				}
				row = proof.deployment(c, latest)
				if latest.At.After(group.At) || latest.At.Equal(group.At) && latest.KnownAt.After(group.KnownAt) {
					group.At, group.KnownAt = latest.At, latest.KnownAt
				}
			}
			// A late report can contain the newest vendor observation while
			// still being too old to replace this deployment's own readback.
			group.statements = append(group.statements, proof.statements...)
			if proof.verifiedAt.After(row.VerifiedAt) && !event.KnownAt.After(latest.KnownAt) {
				row.VerifiedAt, row.VerifiedVersion = proof.verifiedAt, proof.verifiedVersion
				row.verifiedFrom = proof.verifiedFrom
				if row.BusinessCheck == "" {
					row.BusinessCheck = proof.business
				}
			}
		}
		if group != nil {
			group.Deployments = append(group.Deployments, row)
		}
	}
	out := make([]advisoryView, 0, len(groups))
	for _, g := range groups {
		g.finish()
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b advisoryView) int {
		return cmp.Or(cmp.Compare(b.Reopened, a.Reopened), cmp.Compare(b.Affected, a.Affected), cmp.Compare(b.Pending, a.Pending),
			cmp.Compare(a.AdvisoryID, b.AdvisoryID), cmp.Compare(a.ID, b.ID))
	})
	return out
}

func (p advisoryEvidence) deployment(c Case, e Event) advisoryDeployment {
	d := advisoryDeployment{SupplyBinding: p.binding, CaseID: c.ID, Owner: c.Owner, Decision: c.Decision, At: e.At, KnownAt: e.KnownAt,
		Round: c.Lifecycle.Round, Reason: c.Lifecycle.Reason, Artifact: e.Artifact, Filename: e.Filename, Missing: []string{},
		BusinessCheck: p.business, FixedVersions: []string{}}
	if c.Lifecycle.Conflict {
		d.Decision, d.Reason, d.Owner = "conflicting_reports", "conflicting_reports", ""
		return d
	}
	if c.AdvisoryHold != nil {
		// Recreating the advisory page must start from the deployment-only
		// decision, just as the original workspace reduction did.
		d.Decision = c.AdvisoryHold.LocalDecision
	}
	if p.finding.Dependency == nil {
		d.Decision, d.Reason = "needs_evidence", "inventory_binding_missing"
		return d
	}
	d.Owner = p.finding.Dependency.OwnerRef
	if len(e.Reasons) > 0 && c.Lifecycle.Reason != "verification_required" && c.Lifecycle.Reason != "stale_review" {
		d.Reason = e.Reasons[0]
	}
	if r := p.finding.Runtime; r != nil {
		d.Version, d.Revision = r.ResolvedVersion, r.EffectiveRevision
	}
	for _, proof := range p.finding.Evidence {
		switch proof.Role {
		case "runtime":
			d.ObservedAt = proof.ObservedAt
		case "vendor":
			d.vendor = p.finding.Advisory
		}
	}
	return d
}

func orderedReleases(in []ingest.SupplyRelease) []ingest.SupplyRelease {
	out := append([]ingest.SupplyRelease{}, in...)
	slices.SortFunc(out, func(a, b ingest.SupplyRelease) int { return cmp.Compare(a.Version, b.Version) })
	return out
}

func (g *advisoryView) finish() {
	interrupted := g.resolveVendor()
	g.Total = len(g.Deployments)
	for i := range g.Deployments {
		d := &g.Deployments[i]
		if reason := g.holdReason(d, interrupted); reason != "" {
			d.Decision, d.Reason, d.hold = "needs_evidence", reason, true
		} else if d.vendor != nil && g.Status == "active" {
			for _, r := range g.Releases {
				if r.State == "fixed" {
					d.FixedVersions = append(d.FixedVersions, r.Version)
				}
			}
		}
		d.vendor = nil
		if d.Decision == "reopened" && d.Round > 1 {
			d.Reopened = true
			d.AlertID = fmt.Sprintf("%s.%d", d.CaseID, d.Round)
			g.Reopened++
		}
		switch d.Decision {
		case "affected", "failed", "reopened":
			g.Affected++
		case "ready_to_close":
			g.Ready++
		case "fixed", "unaffected":
			g.Monitoring++
		default:
			g.Pending++
		}
		d.describe(d.At.Before(g.At))
	}
	slices.SortFunc(g.Deployments, func(a, b advisoryDeployment) int {
		return cmp.Or(cmp.Compare(a.rank(), b.rank()), cmp.Compare(a.DeploymentID, b.DeploymentID),
			cmp.Compare(a.DependencyID, b.DependencyID), cmp.Compare(a.CaseID, b.CaseID))
	})
}

func (d advisoryDeployment) rank() int {
	switch d.Decision {
	case "reopened":
		return 0
	case "affected", "failed":
		return 1
	case "ready_to_close":
		return 3
	case "fixed", "unaffected":
		return 4
	default:
		return 2
	}
}

func (d *advisoryDeployment) describe(older bool) {
	checkZH, checkEN := "独立业务检查", "an independent business check"
	if d.BusinessCheck != "" {
		checkZH, checkEN = d.BusinessCheck, d.BusinessCheck
	}
	fixes := strings.Join(d.FixedVersions, ", ")
	switch {
	case d.Decision == "conflicting_reports" || d.Reason == "vendor_statements_conflict":
		d.Missing = []string{"conflict_resolution"}
		d.Action, d.ActionZH, d.ActionEN = "resolve_conflict", "核对相互矛盾的原始报告，确认来源、版本和生效时间。", "Reconcile the conflicting reports against original source, version and effective time."
	case d.Reason == "inventory_binding_missing":
		d.Missing = []string{"inventory_binding"}
		d.Action, d.ActionZH, d.ActionEN = "confirm_binding", "向资产团队核对部署、依赖槽位和生效绑定。", "Ask inventory owners to confirm the deployment, dependency slot and effective binding."
	case d.Reason == "advisory_recheck_required" || d.Reason == "verification_required" || d.Reason == "stale_review" || d.Reason == "business_result_not_confirmed" || d.Reason == "business_source_not_independent":
		d.Missing = []string{"independent_readback", "business_result"}
		d.Action, d.ActionZH, d.ActionEN = "verify_change", "补交生效版本、运行修订和独立业务结果，再复核原案。", "Provide the effective version, runtime revision and independent business result for a fresh review."
	case d.Reason == "business_regression":
		d.Missing = []string{"business_result"}
		d.Action, d.ActionZH, d.ActionEN = "investigate_failure", "排查业务回归并重新执行 "+checkZH+"。", "Investigate the regression and rerun "+checkEN+"."
	case d.Decision == "ready_to_close":
		d.Action, d.ActionZH, d.ActionEN = "review_closure", "核对本次回读和 "+checkZH+" 结果，由独立复核人决定关单。", "Have an independent reviewer check the readback and "+checkEN+" before closure."
	case d.Decision == "fixed" || d.Decision == "unaffected":
		d.Action, d.ActionZH, d.ActionEN = "monitor", "保留本次版本证据，在下次部署或公告变更时复查。", "Retain version evidence and recheck after the next deployment or advisory update."
	case strings.HasPrefix(d.Reason, "vendor_") && d.Reason != "vendor_version_statement" || d.Reason == "version_not_covered_by_advisory":
		d.Missing = []string{"vendor_statement"}
		d.Action, d.ActionZH, d.ActionEN = "collect_vendor", "请供应商确认该来源和运行版本的有效公告及明确修复版本。", "Obtain a current vendor statement for the exact origin and version, including any confirmed fix."
	case d.Version == "" && d.Revision != "":
		d.Missing = []string{"runtime_version"}
		d.Action = "collect_runtime"
		d.ActionZH = "补交与运行修订 " + d.Revision + " 对应的实际版本和观测时间，再与公告核对。"
		d.ActionEN = "Provide the resolved version and observation time for revision " + d.Revision + " before matching the advisory."
	case d.Version == "" || d.Revision == "":
		if d.Version == "" {
			d.Missing = append(d.Missing, "runtime_version")
		}
		if d.Revision == "" {
			d.Missing = append(d.Missing, "runtime_revision")
		}
		d.Action, d.ActionZH, d.ActionEN = "collect_runtime", "补交该部署的实际运行版本、修订及独立观测时间，再与公告核对。", "Provide this deployment's resolved version, revision and independent observation time for matching to the advisory."
	case d.Decision != "affected" && d.Decision != "failed" && d.Decision != "reopened":
		d.Missing = []string{"independent_readback", "business_result"}
		d.Action, d.ActionZH, d.ActionEN = "verify_change", "核对部署绑定、实际版本和变更后的独立业务结果。", "Verify the deployment binding, effective version and independent post-change business result."
	case fixes == "":
		d.Missing = []string{"vendor_fix"}
		d.Action, d.ActionZH, d.ActionEN = "collect_vendor", "请供应商确认修复版本并核对受影响范围。", "Ask the vendor to confirm a fixed version and the affected scope."
	case d.Reopened:
		d.Missing = []string{"rollback_cause", "independent_readback", "business_result"}
		d.Action = "review_rollback"
		d.ActionZH = fmt.Sprintf("核对回退到 %s 的原因和当前修订 %s。恢复公告列明的修复版本 %s 后，提供独立回读和 %s 结果。", d.Version, d.Revision, fixes, checkZH)
		d.ActionEN = fmt.Sprintf("Investigate the return to %s at revision %s. Restore a vendor-listed fix (%s), then provide independent readback and results from %s.", d.Version, d.Revision, fixes, checkEN)
	case older:
		d.Missing = []string{"current_runtime", "independent_readback", "business_result"}
		d.Action = "confirm_runtime"
		d.ActionZH = fmt.Sprintf("上次观测为 %s。先确认当前版本，若仍受影响，升级到公告列明的修复版本 %s，再独立核对运行修订和业务结果。", d.Version, fixes)
		d.ActionEN = fmt.Sprintf("Last observed version %s. Confirm the current version. If still affected, apply a vendor-listed fix (%s), then independently verify runtime revision and business results.", d.Version, fixes)
	default:
		d.Missing = []string{"independent_readback", "business_result"}
		d.Action = "upgrade_and_verify"
		d.ActionZH = "升级到公告列明的修复版本 " + fixes + "，独立回读生效版本和修订，并验证业务结果。"
		d.ActionEN = "Upgrade to a vendor-listed fix (" + fixes + "), independently read back the effective version and revision, and verify business results."
	}
}
