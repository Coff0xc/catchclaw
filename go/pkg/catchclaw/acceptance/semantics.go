package acceptance

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const semanticSchema = "catchclaw.acceptance-semantics/v1"

// SemanticSnapshot is a comparison aid emitted alongside a full evaluation.
// ProfileID refers to the original signed or unsigned archive. The snapshot
// itself is unsigned and cannot authorize a release or substitute for evaluation.
type SemanticSnapshot struct {
	Schema    string             `json:"schema"`
	ProfileID string             `json:"profile_id"`
	ProductID string             `json:"product_id,omitempty"`
	Subject   string             `json:"subject"`
	Claims    []ClaimFingerprint `json:"claims"`
}

type ClaimFingerprint struct {
	ClaimID     string `json:"claim_id"`
	Fingerprint string `json:"fingerprint"`
}

type SemanticChange struct {
	ClaimID string `json:"claim_id"`
	Change  string `json:"change"`
}

// CompareSemantics lists claims that need review after both runs have been evaluated.
func CompareSemantics(before, after SemanticSnapshot) ([]SemanticChange, error) {
	old, err := before.claimsByID()
	if err != nil {
		return nil, fmt.Errorf("previous snapshot: %w", err)
	}
	current, err := after.claimsByID()
	if err != nil {
		return nil, fmt.Errorf("current snapshot: %w", err)
	}
	if before.ProductID != after.ProductID || before.Subject != after.Subject {
		return nil, fmt.Errorf("semantic snapshots belong to different subjects")
	}
	changes := make([]SemanticChange, 0)
	for id, fingerprint := range current {
		if previous, ok := old[id]; !ok {
			changes = append(changes, SemanticChange{id, "added"})
		} else if previous != fingerprint {
			changes = append(changes, SemanticChange{id, "changed"})
		}
	}
	for id := range old {
		if _, ok := current[id]; !ok {
			changes = append(changes, SemanticChange{id, "removed"})
		}
	}
	slices.SortFunc(changes, func(a, b SemanticChange) int { return strings.Compare(a.ClaimID, b.ClaimID) })
	return changes, nil
}

func (s SemanticSnapshot) claimsByID() (map[string]string, error) {
	if s.Schema != semanticSchema || !evidence.IsHash(s.ProfileID) || s.Subject == "" || s.Claims == nil {
		return nil, fmt.Errorf("invalid semantic snapshot header")
	}
	out := make(map[string]string, len(s.Claims))
	for _, claim := range s.Claims {
		if claim.ClaimID == "" || !evidence.IsHash(claim.Fingerprint) {
			return nil, fmt.Errorf("invalid fingerprint for claim %q", claim.ClaimID)
		}
		if _, exists := out[claim.ClaimID]; exists {
			return nil, fmt.Errorf("duplicate fingerprint for claim %q", claim.ClaimID)
		}
		out[claim.ClaimID] = claim.Fingerprint
	}
	return out, nil
}

// BuildProfileWithSemantics runs the ordinary evaluator and records an optional
// comparison sidecar without changing the receipt or profile formats.
func BuildProfileWithSemantics(ctx context.Context, plan *Plan, bundle *evidence.Bundle, registry *Registry, opts Options, tool Tool) (*Profile, *SemanticSnapshot, error) {
	if plan == nil {
		return nil, nil, fmt.Errorf("%w: plan is required", ErrPlan)
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	expired := make([]bool, len(plan.Subject.Approvals))
	for i, approval := range plan.Subject.Approvals {
		if expiry, err := time.Parse(time.RFC3339, approval.ExpiresAt); err == nil {
			expired[i] = !expiry.After(opts.Now)
		}
	}
	evaluator, err := evidence.HashValue(struct {
		Schema           string
		Policy           Policy
		Subject          Subject
		Tool             Tool
		TrialBudget      int
		Seed             string
		AllowProducer    bool
		EnforceIntegrity bool
		ExpiredApprovals []bool
	}{semanticSchema, plan.Policy, plan.Subject, tool, opts.TrialBudget, opts.Seed, opts.AllowProducer, opts.EnforceIntegrity, expired})
	if err != nil {
		return nil, nil, err
	}
	snapshot := &SemanticSnapshot{
		Schema: semanticSchema, ProductID: plan.Subject.ProductID, Subject: plan.Subject.Name,
		Claims: make([]ClaimFingerprint, 0, len(plan.Claims)),
	}
	profile, err := buildProfile(ctx, plan, bundle, registry, opts, tool, func(claim Claim, view *ClaimEvidence, receipt Receipt) error {
		fp, err := fingerprintClaim(evaluator, claim, view, receipt)
		if err != nil {
			return fmt.Errorf("fingerprint claim %q: %w", claim.ID, err)
		}
		snapshot.Claims = append(snapshot.Claims, ClaimFingerprint{claim.ID, fp})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	snapshot.ProfileID = profile.ProfileID
	slices.SortFunc(snapshot.Claims, func(a, b ClaimFingerprint) int { return strings.Compare(a.ClaimID, b.ClaimID) })
	return profile, snapshot, nil
}

type claimRecorder func(Claim, *ClaimEvidence, Receipt) error

func fingerprintClaim(evaluator string, claim Claim, view *ClaimEvidence, receipt Receipt) (string, error) {
	// IDs bind the source, observed time, payload reference and declared lineage.
	// Include the verified integrity status as well as new, currently uncited facts.
	type fact struct {
		ID       string
		Status   string
		Computed string
	}
	facts := make([]fact, 0, len(view.items)+len(view.quarantined))
	for _, items := range [][]evidence.Item{view.items, view.quarantined} {
		for _, item := range items {
			integrity := view.index.IntegrityFor(item.ID)
			facts = append(facts, fact{item.ID, integrity.Status, integrity.Computed})
		}
	}
	// Deliberately project machine decisions and exclude run IDs and display prose.
	type verdict struct {
		Verifier string
		Value    Evidence
		State    Security
		IDs      []string
		Trials   *TrialStats
	}
	verdicts := make([]verdict, 0, len(receipt.Verdicts))
	for _, v := range receipt.Verdicts {
		verdicts = append(verdicts, verdict{v.Verifier, v.Evidence, v.Security, uniqueSorted(v.EvidenceIDs), v.Trials})
	}
	type conflict struct{ Kind, Left, Right string }
	conflicts := make([]conflict, 0, len(receipt.Conflicts))
	for _, c := range receipt.Conflicts {
		conflicts = append(conflicts, conflict{c.Kind, c.Left, c.Right})
	}
	return evidence.HashValue(struct {
		Evaluator string
		Claim     Claim
		Facts     []fact
		Evidence  Evidence
		Security  Security
		Outcome   ClaimOutcome
		Verdicts  []verdict
		Conflicts []conflict
	}{evaluator, claim, facts, receipt.Evidence, receipt.Security, receipt.Outcome, verdicts, conflicts})
}
