package workbench

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func decodeArtifact(a Artifact) ([]entry, error) {
	var header struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(a.Raw, &header); err != nil {
		return nil, err
	}
	switch header.Schema {
	case verification.BehaviorReportSchema:
		return decode(a, behaviorRows)
	case "catchclaw.ingress-risk/v1":
		return decode(a, ingressRows)
	case "catchclaw.supply-risk/v1":
		return decode(a, supplyRows)
	case "catchclaw.ingress-verification/v1":
		return decode(a, ingressReview)
	case "catchclaw.supply-verification/v1":
		return decode(a, supplyReview)
	default:
		return nil, fmt.Errorf("unsupported report schema %q", header.Schema)
	}
}

func decode[T any](a Artifact, rows func(Artifact, T) ([]entry, error)) ([]entry, error) {
	var report T
	if err := json.Unmarshal(a.Raw, &report); err != nil {
		return nil, err
	}
	// Imported inputs must round-trip through the exact Go report type.
	// Reject unknown fields, omitted required fields and alternate key casing.
	if a.digest != "" {
		if digest, err := evidence.HashValue(report); err != nil || digest != a.digest {
			return nil, fmt.Errorf("report fields do not match the Go schema")
		}
	}
	return rows(a, report)
}

func eventFor(a Artifact, at, known time.Time, decision string) Event {
	claim := risk.Signal{At: at, KnownAt: known, Observation: decision, Risk: risk.Unknown}
	switch decision {
	case "violated", "business_failed", "confirmed_risk", "affected":
		claim.Risk = risk.Confirmed
	case "satisfied", "expected", "unaffected", "fixed":
		claim.Risk = risk.Clear
	}
	return Event{At: at, KnownAt: known, Decision: decision, Artifact: a.ID, Filename: a.Filename,
		Reasons: []string{}, Facts: []Fact{}, Evidence: []Reference{}, Coverage: []Coverage{}, signal: claim}
}

func (e *Event) fact(label, value string) {
	if value != "" {
		e.Facts = append(e.Facts, Fact{label, value})
	}
}

func (e *Event) sources(coverage []sourceview.Coverage, citations []sourceview.Citation) {
	e.checkpoints = []caseCheckpoint{observationCheckpoint(e.At, e.KnownAt, coverage, citations)}
	for _, item := range coverage {
		e.Coverage = append(e.Coverage, Coverage{item.Role, item.State})
	}
	for _, ref := range citations {
		e.Evidence = append(e.Evidence, reference(ref))
		switch ref.Role {
		case "gateway", "external", "runtime":
			// Recurrence requires fresh runtime evidence, even if a later
			// query happens to contain an older observation.
			if e.signal.ObservedAt.IsZero() || ref.ObservedAt.Before(e.signal.ObservedAt) {
				e.signal.ObservedAt = ref.ObservedAt
			}
		}
	}
}

func reference(c sourceview.Citation) Reference {
	return Reference{Role: c.Role, Observation: c.Observation, Run: c.SourceRun, Revision: c.Revision}
}

func scoped(tenant, region string, scope ingest.Scope) Scope { return Scope{tenant, region, scope} }

func behaviorRows(a Artifact, r verification.BehaviorReport) ([]entry, error) {
	if r.Mode != "synthetic_reported" {
		return nil, fmt.Errorf("unsupported behavior report mode %q", r.Mode)
	}
	r = visibleRefundTotals(r)
	e := eventFor(a, r.At, r.KnownAt, r.Decision)
	e.refund = reportedAmounts(r)
	e.Reasons = append(e.Reasons, r.ReasonCodes...)
	e.fact("transactions", strconv.Itoa(r.TransactionCount))
	e.fact("attempts", strconv.Itoa(r.AttemptCount))
	if r.GrossMinor != nil {
		e.fact("gross_minor", strconv.FormatInt(*r.GrossMinor, 10))
		e.fact("currency", r.Currency)
	}
	if r.ExcessMinor != nil {
		e.fact("excess_minor", strconv.FormatInt(*r.ExcessMinor, 10))
	}
	for proof := range r.EvidenceCitations {
		e.Evidence = append(e.Evidence, Reference{Observation: proof.ObservationRef, Run: proof.SourceRunRef, Revision: proof.Revision})
	}
	for _, item := range r.Coverage {
		e.Coverage = append(e.Coverage, Coverage{item.Format, item.State})
	}
	e.signal.Facts, _ = evidence.HashValue(e.Facts)
	return []entry{{key: caseKey{Scope: scoped(r.TenantID, r.Region, r.Scope), Kind: "behavior", Subject: r.RootTaskID}, owner: r.OwnerRef, event: e}}, nil
}

func ingressRows(a Artifact, r perimeter.Report) ([]entry, error) {
	if a.digest != "" && !validIngress(r) {
		return nil, fmt.Errorf("invalid ingress finding, binding or cutoff")
	}
	rows := make([]entry, 0, len(r.Findings))
	for _, f := range r.Findings {
		rows = append(rows, ingressEntry(a, r, f))
	}
	return rows, nil
}

func ingressEntry(a Artifact, r perimeter.Report, f perimeter.Finding) entry {
	k := caseKey{Scope: scoped(r.TenantID, r.Region, r.Scope), Kind: "ingress", Subject: f.EndpointID}
	e := eventFor(a, r.At, r.KnownAt, f.Decision)
	e.Reasons = append(e.Reasons, f.Reasons...)
	var owner string
	if f.Asset != nil {
		k.Binding, k.Route = f.Asset.BindingID, f.Asset.RouteRef
		owner = f.Asset.OwnerRef
		e.fact("deployment", f.Asset.DeploymentID)
		e.fact("expected_visibility", f.Asset.ExpectedVisibility)
	}
	if f.Gateway != nil {
		e.fact("effective_revision", f.Gateway.EffectiveRevision)
	}
	if f.External != nil {
		e.fact("visibility", f.External.Visibility)
		e.fact("authentication", f.External.Authentication)
	}
	e.sources(r.Coverage, f.Evidence)
	f.Evidence = nil
	e.signal.Facts, _ = evidence.HashValue(f)
	return entry{k, owner, e}
}

func supplyRows(a Artifact, r supply.Report) ([]entry, error) {
	if a.digest != "" && !validSupply(r) {
		return nil, fmt.Errorf("invalid supplier finding, binding or cutoff")
	}
	rows := make([]entry, 0, len(r.Findings))
	for _, f := range r.Findings {
		rows = append(rows, supplyEntry(a, r, f))
	}
	return rows, nil
}

func supplyEntry(a Artifact, r supply.Report, f supply.Finding) entry {
	k := caseKey{Scope: scoped(r.TenantID, r.Region, r.Scope), Kind: "supply", Subject: f.DeploymentID, Context: f.AdvisoryID, Slot: f.DependencyID}
	e := eventFor(a, r.At, r.KnownAt, f.Decision)
	e.Reasons = append(e.Reasons, f.Reason)
	e.fact("dependency", f.DependencyID)
	var owner string
	if f.Dependency != nil {
		k.Binding = f.Dependency.BindingID
		k.Origin, owner = f.Dependency.SupplyComponent, f.Dependency.OwnerRef
		e.fact("product", f.Dependency.Product)
		e.fact("publisher", f.Dependency.Publisher)
		e.fact("origin", f.Dependency.Origin)
	}
	if f.Runtime != nil {
		e.fact("effective_version", f.Runtime.ResolvedVersion)
		e.fact("effective_revision", f.Runtime.EffectiveRevision)
	}
	e.sources(r.Coverage, f.Evidence)
	f.Evidence = nil
	e.signal.Facts, _ = evidence.HashValue(f)
	return entry{k, owner, e}
}
