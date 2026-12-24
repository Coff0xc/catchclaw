package workbench

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Imports check report shape and internal consistency. Source authenticity
// and independent verification cannot be inferred from a report alone.
func validateEntries(rows []entry) error {
	if len(rows) == 0 {
		return fmt.Errorf("report contains no cases")
	}
	seen := map[caseKey]bool{}
	for _, row := range rows {
		k, e := row.key, row.event
		if seen[k] || strings.TrimSpace(k.Scope.TenantID) == "" || strings.TrimSpace(k.Scope.Region) == "" ||
			strings.TrimSpace(k.Scope.Environment) == "" || strings.TrimSpace(k.Scope.Connector) == "" || strings.TrimSpace(k.Subject) == "" {
			return fmt.Errorf("missing or duplicate case identity")
		}
		seen[k] = true
		if e.Review != nil {
			if !validReview(e) {
				return fmt.Errorf("inconsistent review, business checks or closure recommendation")
			}
		} else if k.Kind == "behavior" && !slices.Contains([]string{"satisfied", "violated", "unknown", "business_failed"}, e.Decision) {
			return fmt.Errorf("invalid behavior decision")
		}
	}
	return nil
}

func validReview(e Event) bool {
	r := e.Review
	if !evidence.IsHash(r.KernelCaseID) || !ingest.EvidenceReference(r.ChangeRef) ||
		!slices.Contains([]string{"needs_evidence", "failed", "ready_to_close", "reopened"}, e.Decision) ||
		r.CloseRecommended != (e.Decision == "ready_to_close") || (e.Decision == "reopened" && r.FollowUp == "") {
		return false
	}
	if !r.CloseRecommended && e.Decision != "reopened" {
		return true
	}
	for _, c := range r.Checks {
		if c.State != "passed" || c.Evidence == nil || c.Evidence.Observation == "" {
			return false
		}
	}
	if r.Baseline == "confirmed_risk" {
		return r.Readback == "expected" && len(r.Checks) == 2 && r.Checks[0].Label == "authorized" && r.Checks[1].Label == "unauthorized" &&
			((r.CloseRecommended && (r.FollowUp == "" || r.FollowUp == "expected")) || (!r.CloseRecommended && r.FollowUp == "confirmed_risk"))
	}
	return r.Baseline == "affected" && r.Readback == "fixed" && len(r.Checks) == 1 &&
		((r.CloseRecommended && (r.FollowUp == "" || r.FollowUp == "fixed")) || (!r.CloseRecommended && r.FollowUp == "affected"))
}

func validCutoff(at, known time.Time, age int64, coverage int) bool {
	return !at.IsZero() && !known.Before(at) && age > 0 && coverage == 3
}

func validIngress(r perimeter.Report) bool {
	if !validCutoff(r.At, r.KnownAt, r.MaxAgeMS, len(r.Coverage)) {
		return false
	}
	for _, f := range r.Findings {
		if !ingest.EvidenceReference(f.EndpointID) ||
			(f.Asset != nil && (!f.Asset.Valid() || f.Asset.EndpointID != f.EndpointID)) ||
			(f.Gateway != nil && (!f.Gateway.Valid() || f.Asset == nil || f.Gateway.IngressBinding != f.Asset.IngressBinding)) ||
			(f.External != nil && (!f.External.Valid() || f.Asset == nil || f.External.IngressBinding != f.Asset.IngressBinding)) {
			return false
		}
		if f.Decision != "needs_evidence" && ((f.Decision != "confirmed_risk" && f.Decision != "expected") ||
			f.Asset == nil || f.Gateway == nil || f.External == nil || len(f.Evidence) != 3) {
			return false
		}
	}
	return true
}

func validSupply(r supply.Report) bool {
	if !validCutoff(r.At, r.KnownAt, r.MaxAgeMS, len(r.Coverage)) {
		return false
	}
	for _, f := range r.Findings {
		d := f.Dependency
		if !ingest.EvidenceReference(f.DeploymentID) || !ingest.EvidenceReference(f.DependencyID) ||
			(d != nil && (!d.Valid() || d.SupplySlot != f.SupplySlot)) ||
			(f.Runtime != nil && (!f.Runtime.Valid() || d == nil || f.Runtime.SupplyBinding != d.SupplyBinding || f.Runtime.SupplyComponent != d.SupplyComponent)) ||
			(f.Advisory != nil && (!f.Advisory.Valid() || d == nil || f.Advisory.AdvisoryID != f.AdvisoryID || f.Advisory.SupplyComponent != d.SupplyComponent)) {
			return false
		}
		if f.Decision != "needs_evidence" && (d == nil || f.Runtime == nil || f.Advisory == nil || len(f.Evidence) != 3 ||
			!slices.Contains(f.Advisory.Releases, ingest.SupplyRelease{Version: f.Runtime.ResolvedVersion, State: f.Decision})) {
			return false
		}
	}
	return true
}
