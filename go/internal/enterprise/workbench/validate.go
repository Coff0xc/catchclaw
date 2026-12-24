package workbench

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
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
	if !evidence.IsHash(r.KernelCaseID) || !ingest.EvidenceReference(r.ChangeRef) {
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
	return true
}

func validCutoff(at, known time.Time, age int64, coverage int) bool {
	return !at.IsZero() && !known.Before(at) && age > 0 && age <= int64((1<<63-1)/time.Millisecond) && coverage == 3
}

// Each citation must point to the run registered for that role, at the
// reported cutoff. A well-formed hash alone establishes none of these links.
func proofMatches(c sourceview.Coverage, p sourceview.Citation, at time.Time, age int64) bool {
	return c.State == "reported" && c.Role == p.Role && c.SourceID != "" && ingest.EvidenceReference(c.AuthorityRef) &&
		evidence.IsHash(c.SourceRun) && c.SourceRun == p.SourceRun && evidence.IsHash(p.Observation) && p.Revision != "" &&
		!p.ObservedAt.IsZero() && !p.ObservedAt.After(at) && at.Sub(p.ObservedAt).Milliseconds() <= age
}

// One verification runs against one source policy. Snapshot runs can change
// across checkpoints, but neither the registered source nor its authority can.
func sameRegistrations(a, b []sourceview.Coverage) bool {
	return slices.EqualFunc(a, b, func(x, y sourceview.Coverage) bool {
		return x.Role == y.Role && x.SourceID == y.SourceID && x.AuthorityRef == y.AuthorityRef
	})
}

func sourceReused(c sourceview.Coverage, others []sourceview.Coverage) bool {
	return slices.ContainsFunc(others, func(other sourceview.Coverage) bool {
		return (c.SourceID != "" && c.SourceID == other.SourceID) || (c.SourceRun != "" && c.SourceRun == other.SourceRun)
	})
}

func validSources(coverage []sourceview.Coverage, proofs []sourceview.Citation, roles []string, at time.Time, age int64, complete bool) bool {
	if len(coverage) != len(roles) || (complete && (len(proofs) != len(roles) || !sourceview.Independent(coverage))) {
		return false
	}
	for i, c := range coverage {
		if c.Role != roles[i] || c.State == "" || sourceReused(c, coverage[:i]) {
			return false
		}
	}
	for i, p := range proofs {
		index := slices.Index(roles, p.Role)
		if index < 0 || !proofMatches(coverage[index], p, at, age) {
			return false
		}
		for _, prior := range proofs[:i] {
			if p.Role == prior.Role || p.SourceRun == prior.SourceRun || p.Observation == prior.Observation {
				return false
			}
		}
	}
	return true
}

func validBusinessSource(c sourceview.Coverage, sources []sourceview.Coverage, readback []sourceview.Citation, at time.Time, age int64, proofs ...*sourceview.Citation) bool {
	if c.Role != "business" || c.State == "" || sourceReused(c, sources) {
		return false
	}
	for i, p := range proofs {
		if p == nil {
			continue
		}
		if !proofMatches(c, *p, at, age) || slices.ContainsFunc(readback, func(ref sourceview.Citation) bool { return p.Observation == ref.Observation }) {
			return false
		}
		for _, prior := range proofs[:i] {
			if prior != nil && p.Observation == prior.Observation {
				return false
			}
		}
	}
	return true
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
		if !f.ConsistentDecision() || !validSources(r.Coverage, f.Evidence, []string{"asset", "gateway", "external"}, r.At, r.MaxAgeMS, f.Decision != "needs_evidence") {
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
		if !validSources(r.Coverage, f.Evidence, []string{"inventory", "runtime", "vendor"}, r.At, r.MaxAgeMS, f.Decision != "needs_evidence") {
			return false
		}
		if f.Decision != "needs_evidence" && (d == nil || f.Runtime == nil || f.Advisory == nil || f.Reason != "vendor_version_statement" ||
			!slices.Contains(f.Advisory.Releases, ingest.SupplyRelease{Version: f.Runtime.ResolvedVersion, State: f.Decision})) {
			return false
		}
	}
	return true
}
