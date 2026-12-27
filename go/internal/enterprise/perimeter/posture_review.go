package perimeter

import (
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/localreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	PostureRegistrationSchema = "catchclaw.perimeter-review-registration/v1"
	PostureEvidenceSchema     = "catchclaw.perimeter-review-evidence/v1"
	PostureReportSchema       = "catchclaw.perimeter-posture-review/v1"
)

var postureProfile = localreview.Profile{
	Purpose: ingest.PerimeterReviewPurpose, RegistrationSchema: PostureRegistrationSchema, EvidenceSchema: PostureEvidenceSchema,
	Role: postureRole, Authorize: ingest.Policy.AuthorizePerimeterReview, Normalize: ingest.NormalizePerimeterReview,
}

func postureRole(schema string) string {
	switch schema {
	case ingest.IngressAssetsSchema:
		return "asset"
	case ingest.IngressGatewaySchema:
		return "gateway"
	case ingest.IngressObserverSchema:
		return "external"
	default:
		return ""
	}
}

type postureInput struct {
	localreview.Dataset
	EndpointID string `json:"endpoint_id,omitempty"`
}

type PostureFinding struct {
	Finding
	FindingID        string `json:"finding_id,omitempty"`
	ObservedRestored bool   `json:"posture_restored_after_risk,omitempty"`
	Recurred         bool   `json:"confirmed_risk_recurred,omitempty"`
}

type PosturePointReport struct {
	localreview.Checkpoint
	Coverage           []Coverage            `json:"coverage"`
	Receipts           []localreview.Receipt `json:"receipts"`
	InventoryEndpoints *int                  `json:"inventory_endpoints"`
	Findings           []PostureFinding      `json:"findings"`
}

type PostureReviewReport struct {
	Schema             string                  `json:"schema"`
	TenantID           string                  `json:"tenant_id"`
	Region             string                  `json:"region"`
	DataClass          string                  `json:"data_class"`
	Scope              ingest.Scope            `json:"scope"`
	ReviewedAt         time.Time               `json:"authorization_checked_at"`
	AuthorizationRef   string                  `json:"authorization_ref"`
	RegistrationDigest string                  `json:"registration_digest"`
	EvidenceDigest     string                  `json:"evidence_digest"`
	MaxAgeSeconds      int64                   `json:"max_age_seconds"`
	RejectedCaptures   []localreview.Rejection `json:"rejected_captures"`
	Checkpoints        []PosturePointReport    `json:"checkpoints"`
}

// ValidatePostureRegistration permits a local application to validate current
// operator approval before opening the evidence file.
func ValidatePostureRegistration(raw []byte, now time.Time) error {
	_, err := localreview.ParseRegistration(raw, now.UTC(), postureProfile)
	return err
}

// EvaluatePostureReview only evaluates provided source captures. It never
// obtains an endpoint observation, performs a check or changes configuration.
func EvaluatePostureReview(registrationData, evidenceData []byte, now time.Time) (PostureReviewReport, error) {
	now = now.UTC()
	registration, err := localreview.ParseRegistration(registrationData, now, postureProfile)
	if err != nil {
		return PostureReviewReport{}, err
	}
	var in postureInput
	if localreview.ExactDocument(evidenceData, &in) != nil || in.EndpointID != "" && !ingest.EvidenceReference(in.EndpointID) {
		return PostureReviewReport{}, fmt.Errorf("invalid perimeter review evidence document or endpoint identity")
	}
	if err := localreview.ValidateDataset(in.Dataset, registration, now, postureProfile); err != nil {
		return PostureReviewReport{}, err
	}
	registrationDigest, err := evidence.HashJSON(registrationData)
	if err != nil {
		return PostureReviewReport{}, err
	}
	evidenceDigest, err := evidence.HashJSON(evidenceData)
	if err != nil {
		return PostureReviewReport{}, err
	}
	session, err := localreview.Prepare(postureProfile, registration, in.Captures, now)
	if err != nil {
		return PostureReviewReport{}, err
	}
	out := PostureReviewReport{
		Schema: PostureReportSchema, TenantID: registration.TenantID, Region: registration.Region, DataClass: registration.DataClass,
		Scope: registration.Scope, ReviewedAt: now, AuthorizationRef: registration.AuthorizationRef, RegistrationDigest: registrationDigest,
		EvidenceDigest: evidenceDigest, MaxAgeSeconds: in.MaxAgeSeconds, RejectedCaptures: session.Rejected, Checkpoints: []PosturePointReport{},
	}
	histories := map[string]postureHistory{}
	total := 0
	for _, checkpoint := range in.Checkpoints {
		point, err := posturePoint(registration, in, session, checkpoint)
		if err != nil {
			return PostureReviewReport{}, err
		}
		total += len(point.Findings)
		if total > 8192 {
			return PostureReviewReport{}, fmt.Errorf("perimeter review finding limit exceeded")
		}
		for i := range point.Findings {
			f := &point.Findings[i]
			if f.FindingID != "" {
				h := histories[f.FindingID]
				h.observe(f)
				histories[f.FindingID] = h
			}
		}
		out.Checkpoints = append(out.Checkpoints, point)
	}
	return out, nil
}

func posturePoint(registration localreview.Registration, in postureInput, session localreview.Session,
	checkpoint localreview.Checkpoint) (PosturePointReport, error) {
	point := session.At(checkpoint)
	policy := session.Policy()
	q := Query{Query: inventory.Query{TenantID: registration.TenantID, Region: registration.Region,
		Scope: registration.Scope, At: checkpoint.At.UTC()}, KnownAt: checkpoint.KnownAt.UTC(),
		MaxAge: time.Duration(in.MaxAgeSeconds) * time.Second, Endpoint: in.EndpointID}
	assets, err := sourceview.ReadPerimeterReview[ingest.IngressAsset](q.snapshot(), policy, point.Batches, "asset", ingest.IngressAssetsSchema, ingest.IngressAssetKind)
	if err != nil {
		return PosturePointReport{}, err
	}
	gateway, err := sourceview.ReadPerimeterReview[ingest.IngressGateway](q.snapshot(), policy, point.Batches, "gateway", ingest.IngressGatewaySchema, ingest.IngressGatewayKind)
	if err != nil {
		return PosturePointReport{}, err
	}
	external, err := sourceview.ReadPerimeterReview[ingest.IngressObserver](q.snapshot(), policy, point.Batches, "external", ingest.IngressObserverSchema, ingest.IngressObserverKind)
	if err != nil {
		return PosturePointReport{}, err
	}
	for _, coverage := range []*sourceview.Coverage{&assets.Coverage, &gateway.Coverage, &external.Coverage} {
		point.ApplyCoverage(coverage)
	}
	coverage := []Coverage{assets.Coverage, gateway.Coverage, external.Coverage}
	assessed := reconcile(q, assets, gateway, external, localreview.Independent(registration.OperatorAuthorityRef, coverage))
	out := PosturePointReport{Checkpoint: checkpoint, Coverage: assessed.Coverage, Receipts: point.Receipts(coverage), Findings: []PostureFinding{}}
	if assets.Coverage.State == "reported" {
		endpoints := map[string]bool{}
		for _, row := range assets.Rows {
			endpoints[row.Fact.EndpointID] = true
		}
		count := len(endpoints)
		out.InventoryEndpoints = &count
	}
	for _, finding := range assessed.Findings {
		f := PostureFinding{Finding: finding}
		if f.Asset != nil {
			id, err := postureFindingID(registration, *f.Asset)
			if err != nil {
				return PosturePointReport{}, err
			}
			f.FindingID = id
		}
		out.Findings = append(out.Findings, f)
	}
	return out, nil
}

// A changed asset binding or deployment/visibility intent is a distinct
// posture subject. It may not inherit a prior observed repair or recurrence.
func postureFindingID(registration localreview.Registration, asset ingest.IngressAsset) (string, error) {
	return evidence.HashValue(struct {
		Tenant, Region, Deployment, Asset, Protocol, Expected string
		Scope                                                 ingest.Scope
		Binding                                               ingest.IngressBinding
	}{registration.TenantID, registration.Region, asset.DeploymentID, asset.AssetRef, asset.Protocol, asset.ExpectedVisibility,
		registration.Scope, asset.IngressBinding})
}

type postureWitness struct {
	revision              string
	gatewayAt, externalAt time.Time
}

type postureHistory struct {
	risk, restored postureWitness
}

func (h *postureHistory) observe(f *PostureFinding) {
	if f.Gateway == nil || f.External == nil || (f.Decision != "confirmed_risk" && f.Decision != "expected") {
		return
	}
	current := postureWitness{revision: f.Gateway.EffectiveRevision}
	for _, proof := range f.Evidence {
		switch proof.Role {
		case "gateway":
			current.gatewayAt = proof.ObservedAt
		case "external":
			current.externalAt = proof.ObservedAt
		}
	}
	if current.gatewayAt.IsZero() || current.externalAt.IsZero() {
		return
	}
	if f.Decision == "expected" {
		if h.restored.gatewayAt.IsZero() && current.provesAfter(h.risk) && current.revision != h.risk.revision {
			h.restored, f.ObservedRestored = current, true
		}
		return
	}
	if current.provesAfter(h.restored) {
		h.restored, f.Recurred = postureWitness{}, true
	}
	if h.risk.gatewayAt.IsZero() || current.gatewayAt.After(h.risk.gatewayAt) {
		h.risk.gatewayAt, h.risk.revision = current.gatewayAt, current.revision
	}
	if h.risk.externalAt.IsZero() || current.externalAt.After(h.risk.externalAt) {
		h.risk.externalAt = current.externalAt
	}
}

func (w postureWitness) provesAfter(previous postureWitness) bool {
	return !previous.gatewayAt.IsZero() && !previous.externalAt.IsZero() &&
		w.gatewayAt.After(previous.gatewayAt) && w.externalAt.After(previous.externalAt)
}
