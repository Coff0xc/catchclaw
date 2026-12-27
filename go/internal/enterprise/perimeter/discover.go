// Package perimeter reconciles authorized, previously collected ingress exports.
package perimeter

import (
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

type Query struct {
	inventory.Query
	KnownAt  time.Time
	MaxAge   time.Duration
	Endpoint string
}

type Report struct {
	Schema   string       `json:"schema"`
	TenantID string       `json:"tenant_id"`
	Region   string       `json:"region"`
	Scope    ingest.Scope `json:"scope"`
	At       time.Time    `json:"at"`
	KnownAt  time.Time    `json:"known_at"`
	MaxAgeMS int64        `json:"max_age_ms"`
	Coverage []Coverage   `json:"coverage"`
	Findings []Finding    `json:"findings"`
}

type Finding struct {
	EndpointID string                  `json:"endpoint_id"`
	Decision   string                  `json:"decision"`
	Reasons    []string                `json:"reason_codes"`
	Asset      *ingest.IngressAsset    `json:"asset,omitempty"`
	Gateway    *ingest.IngressGateway  `json:"gateway,omitempty"`
	External   *ingest.IngressObserver `json:"external,omitempty"`
	Evidence   []Citation              `json:"evidence"`
}

func Discover(q Query, policy ingest.Policy, batches []ingest.Batch) (Report, error) {
	if q.KnownAt.IsZero() {
		q.KnownAt = q.At
	}
	if q.At.IsZero() || q.KnownAt.Before(q.At) || q.MaxAge < time.Millisecond || q.TenantID == "" || q.TenantID != policy.TenantID ||
		q.Region == "" || q.Region != policy.Region || q.Scope.Environment == "" || q.Scope.Connector == "" ||
		policy.DataClass != "synthetic" || policy.Purpose != "risk_assessment" || q.Endpoint != "" && !ingest.EvidenceReference(q.Endpoint) {
		return Report{}, fmt.Errorf("authorized synthetic ingress scope, ordered cutoffs and positive evidence age are required")
	}
	q.At, q.KnownAt = q.At.UTC(), q.KnownAt.UTC()
	assets, err := sourceview.Read[ingest.IngressAsset](q.snapshot(), policy, batches, "asset", ingest.IngressAssetsSchema, ingest.IngressAssetKind)
	if err != nil {
		return Report{}, err
	}
	gateways, err := sourceview.Read[ingest.IngressGateway](q.snapshot(), policy, batches, "gateway", ingest.IngressGatewaySchema, ingest.IngressGatewayKind)
	if err != nil {
		return Report{}, err
	}
	observers, err := sourceview.Read[ingest.IngressObserver](q.snapshot(), policy, batches, "external", ingest.IngressObserverSchema, ingest.IngressObserverKind)
	if err != nil {
		return Report{}, err
	}
	return reconcile(q, assets, gateways, observers, true), nil
}

// reconcile applies the existing ingress posture semantics to three selected
// snapshots. The local review route adds its current grant and operator
// independence checks before calling the same assessment.
func reconcile(q Query, assets sourceview.Snapshot[ingest.IngressAsset], gateways sourceview.Snapshot[ingest.IngressGateway],
	observers sourceview.Snapshot[ingest.IngressObserver], separateOperator bool) Report {
	coverage := []Coverage{assets.Coverage, gateways.Coverage, observers.Coverage}
	report := Report{Schema: "catchclaw.ingress-risk/v1", TenantID: q.TenantID, Region: q.Region, Scope: q.Scope,
		At: q.At, KnownAt: q.KnownAt, MaxAgeMS: q.MaxAge.Milliseconds(), Coverage: coverage, Findings: []Finding{}}
	var ids []string
	if q.Endpoint != "" {
		ids = []string{q.Endpoint}
	} else {
		for _, row := range assets.Rows {
			ids = append(ids, row.Fact.EndpointID)
		}
		slices.Sort(ids)
		ids = slices.Compact(ids)
	}
	separate := separateOperator && sourceview.Independent(coverage)
	for _, id := range ids {
		f := Finding{EndpointID: id, Decision: "needs_evidence", Reasons: []string{}, Evidence: []Citation{}}
		asset, why := byEndpoint(assets.Rows, id, func(v ingest.IngressAsset) ingest.IngressBinding { return v.IngressBinding })
		if why != "" {
			f.Reasons = []string{missing(assets.Coverage, why)}
		} else {
			gateway, gWhy := byEndpoint(gateways.Rows, id, func(v ingest.IngressGateway) ingest.IngressBinding { return v.IngressBinding })
			external, eWhy := byEndpoint(observers.Rows, id, func(v ingest.IngressObserver) ingest.IngressBinding { return v.IngressBinding })
			f.Asset, f.Evidence = &asset.Fact, append(f.Evidence, asset.Proof)
			addGate(&f, gateway, missing(gateways.Coverage, gWhy))
			addExternal(&f, external, missing(observers.Coverage, eWhy))
			if !separate {
				f.Reasons = append(f.Reasons, "sources_not_independent")
			}
			if len(f.Reasons) == 0 {
				f.assess()
			}
		}
		report.Findings = append(report.Findings, f)
	}
	return report
}

func missing(coverage Coverage, why string) string {
	if coverage.State != "reported" {
		return coverage.Role + "_" + coverage.State
	}
	if why != "" {
		return coverage.Role + "_" + why
	}
	return ""
}

func addGate(f *Finding, row sourceview.Row[ingest.IngressGateway], why string) {
	if why != "" {
		f.Reasons = append(f.Reasons, why)
		return
	}
	if row.Fact.IngressBinding != f.Asset.IngressBinding {
		f.Reasons = append(f.Reasons, "gateway_binding_mismatch")
		return
	}
	f.Gateway, f.Evidence = &row.Fact, append(f.Evidence, row.Proof)
}

func addExternal(f *Finding, row sourceview.Row[ingest.IngressObserver], why string) {
	if why != "" {
		f.Reasons = append(f.Reasons, why)
		return
	}
	if row.Fact.IngressBinding != f.Asset.IngressBinding {
		f.Reasons = append(f.Reasons, "external_binding_mismatch")
		return
	}
	f.External, f.Evidence = &row.Fact, append(f.Evidence, row.Proof)
}

func (f *Finding) assess() {
	if f.External.Visibility == "public" && f.Asset.ExpectedVisibility == "private" {
		f.Reasons = append(f.Reasons, "unexpected_public_exposure")
	}
	if f.External.Visibility == "public" && (f.External.Authentication == "optional" || f.External.Authentication == "none") {
		f.Reasons = append(f.Reasons, "public_authentication_weakened")
	}
	if len(f.Reasons) != 0 {
		f.Decision = "confirmed_risk"
		return
	}
	if f.Gateway.Visibility != f.Asset.ExpectedVisibility || f.External.Visibility != f.Asset.ExpectedVisibility {
		f.Reasons = append(f.Reasons, "visibility_not_reconciled")
	}
	if f.Gateway.Authentication != "required" || f.External.Visibility == "public" && f.External.Authentication != "required" {
		f.Reasons = append(f.Reasons, "authentication_not_reconciled")
	}
	if len(f.Reasons) == 0 {
		f.Decision = "expected"
	}
}

// ConsistentDecision checks that a positive assessment was derived from
// the reported controls. Missing evidence takes precedence over assessment.
func (f Finding) ConsistentDecision() bool {
	if f.Decision == "needs_evidence" {
		return len(f.Reasons) > 0
	}
	if f.Asset == nil || f.Gateway == nil || f.External == nil {
		return false
	}
	result := f
	result.Decision, result.Reasons = "needs_evidence", nil
	result.assess()
	return result.Decision == f.Decision && slices.Equal(result.Reasons, f.Reasons)
}
