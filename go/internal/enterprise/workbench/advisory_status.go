package workbench

import (
	"cmp"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

// A hold is an explanation of current disposition, never an observation.
// At, KnownAt, observation, verification, and evidence stay with the case.
type advisoryHold struct {
	GroupID       string       `json:"group_id"`
	Status        string       `json:"status"`
	Reason        string       `json:"reason"`
	LocalDecision string       `json:"local_decision"`
	VendorAt      time.Time    `json:"vendor_at,omitzero"`
	VendorKnownAt time.Time    `json:"vendor_known_at,omitzero"`
	Label         catalog.Text `json:"label"`
}

func holdLabel(reason string) catalog.Text {
	switch reason {
	case "vendor_advisory_withdrawn":
		return catalog.Text{EN: "The vendor withdrew the advisory.", ZH: "厂商已撤回公告。"}
	case "vendor_statements_conflict":
		return catalog.Text{EN: "Vendor statements conflict at the same observation time.", ZH: "同一观测时点的厂商声明相互冲突。"}
	case "advisory_recheck_required":
		return catalog.Text{EN: "The advisory changed. Repeat the independent runtime and business checks.", ZH: "公告曾有变动，须重新独立核实运行版本与业务结果。"}
	default:
		return catalog.Text{EN: "The deployment needs a matching vendor statement.", ZH: "该部署缺少与当前公告一致的厂商声明。"}
	}
}

// Apply once, before indexing cases and computing notification changes.
// Only an independently matched vendor statement can suspend other rows.
// Nothing here can create a deployment fact, a new round, or a closure.
func (w *Workspace) applyAdvisoryHolds() []advisoryView {
	cases := map[string]*Case{}
	for i := range w.Cases {
		c := &w.Cases[i]
		if c.Kind == "supply" {
			cases[c.ID] = c
		}
	}
	groups := (snapshot{Workspace: *w}).advisories()
	for _, g := range groups {
		for _, d := range g.Deployments {
			c := cases[d.CaseID]
			c.advisoryReissuedAt = g.reissuedAt
			if !d.hold {
				continue
			}
			c.AdvisoryHold = &advisoryHold{
				GroupID: g.ID, Status: g.Status, Reason: d.Reason, LocalDecision: c.Decision,
				VendorAt: g.VendorAt, VendorKnownAt: g.VendorKnownAt, Label: holdLabel(d.Reason),
			}
			c.Decision = "needs_evidence"
			c.Lifecycle.Risk, c.Lifecycle.State = risk.Unknown, risk.StatePending
			c.Lifecycle.Reason, c.Lifecycle.CloseRecommended = d.Reason, false
		}
	}
	return groups
}

type vendorStatement struct {
	at, knownAt time.Time
	status      string
	releases    []ingest.SupplyRelease
}

// Embedded baseline, readback and follow-up can contain distinct statements.
// Validate the deployment binding and component before considering any one.
func (p *advisoryEvidence) captureStatement(f supply.Finding, knownAt time.Time) {
	if f.Dependency == nil || f.Dependency.SupplyBinding != p.binding || f.Dependency.SupplyComponent != p.key.SupplyComponent ||
		f.Advisory == nil || f.AdvisoryID != p.key.AdvisoryID {
		return
	}
	for _, proof := range f.Evidence {
		if proof.Role == "vendor" {
			p.statements = append(p.statements, vendorStatement{proof.ObservedAt, knownAt, f.Advisory.Status, orderedReleases(f.Advisory.Releases)})
			return
		}
	}
}

// A later query over an old export cannot supersede a withdrawal. Resolve
// ties by conflict, not arrival order. The knowledge cutoff identifies the
// first report establishing that status, including a late contradiction.
func (g *advisoryView) resolveVendor() time.Time {
	slices.SortFunc(g.statements, func(a, b vendorStatement) int {
		return cmp.Or(a.at.Compare(b.at), a.knownAt.Compare(b.knownAt))
	})
	var interrupted time.Time
	for _, v := range g.statements {
		differs := g.Status != v.status || !slices.Equal(g.Releases, v.releases)
		if v.at.After(g.VendorAt) {
			if differs {
				interrupted = g.VendorAt
				// A single import can include a withdrawal and its correction.
				// Bind handoff to the correction, not just the final decision.
				if v.status == "active" && !interrupted.IsZero() {
					g.reissuedAt = v.at
				}
			}
			g.VendorAt, g.VendorKnownAt, g.Status, g.Releases = v.at, v.knownAt, v.status, v.releases
		} else if differs && g.Status != "conflicting_reports" {
			g.Status, g.VendorKnownAt, g.Releases = "conflicting_reports", v.knownAt, []ingest.SupplyRelease{}
		}
	}
	g.statements = nil
	if g.Status != "active" {
		g.reissuedAt = time.Time{}
	}
	return interrupted
}

func (g *advisoryView) holdReason(d *advisoryDeployment, interrupted time.Time) string {
	switch {
	case d.Decision == "conflicting_reports" || d.Reason == "inventory_binding_missing":
		return ""
	case g.Status == "withdrawn":
		return "vendor_advisory_withdrawn"
	case g.Status == "conflicting_reports":
		return "vendor_statements_conflict"
	case g.Status != "active" || d.vendor == nil || d.vendor.Status != "active" || !slices.Equal(g.Releases, orderedReleases(d.vendor.Releases)):
		return "vendor_confirmation_required"
	case d.Decision == "ready_to_close" && !interrupted.IsZero() && !d.verifiedFrom.After(interrupted):
		return "advisory_recheck_required"
	default:
		return ""
	}
}

// A corrected advisory may restore an earlier risk assessment, but cannot
// refresh independent readback, business evidence or a previous vendor proof.
func verificationStart(v *supply.Verification) time.Time {
	if v.Business.Evidence == nil {
		return time.Time{}
	}
	start := v.Business.Evidence.ObservedAt
	for _, proof := range v.Readback.Findings[0].Evidence {
		if (proof.Role == "runtime" || proof.Role == "vendor") && proof.ObservedAt.Before(start) {
			start = proof.ObservedAt
		}
	}
	return start
}
