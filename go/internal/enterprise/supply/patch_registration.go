package supply

import (
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/localreview"
)

const (
	PatchRegistrationSchema = "catchclaw.supply-review-registration/v1"
	PatchEvidenceSchema     = "catchclaw.supply-review-evidence/v1"
	PatchReportSchema       = "catchclaw.supply-patch-review/v1"
)

var patchProfile = localreview.Profile{
	Purpose: ingest.SupplyReviewPurpose, RegistrationSchema: PatchRegistrationSchema, EvidenceSchema: PatchEvidenceSchema,
	Role: sourceRole, Authorize: ingest.Policy.AuthorizeSupplyReview, Normalize: ingest.NormalizeSupplyReview,
}

type patchRegistration = localreview.Registration
type PatchCheckpoint = localreview.Checkpoint
type patchCapture = localreview.Capture

type patchInput struct {
	localreview.Dataset
	DeploymentID string `json:"deployment_id,omitempty"`
	DependencyID string `json:"dependency_id,omitempty"`
	AdvisoryID   string `json:"advisory_id,omitempty"`
}

func sourceRole(schema string) string {
	switch schema {
	case ingest.SupplyInventorySchema:
		return "inventory"
	case ingest.SupplyRuntimeSchema:
		return "runtime"
	case ingest.SupplyAdvisorySchema, ingest.SupplyAdvisoryV2Schema:
		return "vendor"
	default:
		return ""
	}
}

func parsePatchRegistration(raw []byte, now time.Time) (patchRegistration, error) {
	return localreview.ParseRegistration(raw, now, patchProfile)
}

// ValidatePatchRegistration checks the operator's review grant before a
// local application's evidence file is opened.
func ValidatePatchRegistration(raw []byte, now time.Time) error {
	_, err := parsePatchRegistration(raw, now.UTC())
	return err
}

func parsePatchInput(raw []byte, r patchRegistration, now time.Time) (patchInput, error) {
	var in patchInput
	if localreview.ExactDocument(raw, &in) != nil || !optionalReference(in.DeploymentID) ||
		!optionalReference(in.DependencyID) || !optionalReference(in.AdvisoryID) {
		return in, fmt.Errorf("invalid supply review evidence scope, limits or checkpoints")
	}
	if err := localreview.ValidateDataset(in.Dataset, r, now, patchProfile); err != nil {
		return in, err
	}
	return in, nil
}
