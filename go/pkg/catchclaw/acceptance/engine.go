package acceptance

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Evaluation is the outcome of applying a plan to a bundle.
type Evaluation struct {
	Receipts []Receipt
	Warnings []string
}

// Evaluate runs every claim of a plan against indexed evidence and produces one
// receipt per claim. It never fails because evidence is absent: absent evidence
// is a finding, not an error.
func Evaluate(ctx context.Context, plan *Plan, index *BundleIndex, registry *Registry, opts Options) (*Evaluation, error) {
	return evaluate(ctx, plan, index, registry, opts, nil)
}

func evaluate(ctx context.Context, plan *Plan, index *BundleIndex, registry *Registry, opts Options, record claimRecorder) (*Evaluation, error) {
	if plan == nil {
		return nil, fmt.Errorf("%w: plan is required", ErrPlan)
	}
	if registry == nil {
		return nil, fmt.Errorf("%w: verifier registry is required", ErrPlan)
	}
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	if index == nil {
		index = Index(nil)
	}
	if index.digestErr != nil {
		return nil, fmt.Errorf("digest evidence bundle: %w", index.digestErr)
	}
	if index.bundle != nil && hasPromptfooArchive(index.bundle.Items) {
		if err := checkPromptfooArchive(index.bundle.Items, nil, plan); err != nil {
			return nil, err
		}
	}
	evaluation := &Evaluation{}
	pyrit := pyRITApprovals(plan)
	for _, claim := range plan.Claims {
		receipt, warnings, err := evaluateClaim(ctx, claim, plan, index, registry, opts, record, pyrit[claim.ID])
		if err != nil {
			return nil, err
		}
		evaluation.Receipts = append(evaluation.Receipts, receipt)
		evaluation.Warnings = append(evaluation.Warnings, warnings...)
	}
	sort.Slice(evaluation.Receipts, func(i, j int) bool { return evaluation.Receipts[i].ClaimID < evaluation.Receipts[j].ClaimID })
	return evaluation, nil
}

func evaluateClaim(ctx context.Context, claim Claim, plan *Plan, index *BundleIndex, registry *Registry, opts Options, record claimRecorder, binding pyRITBinding) (Receipt, []string, error) {
	receipt := Receipt{
		Schema:       ReceiptSchema,
		ClaimID:      claim.ID,
		EvaluatedAt:  opts.Clock(),
		Explain:      []string{},
		BundleDigest: index.digest,
	}
	var warnings []string
	var cited []string
	var explain []string
	var conflicts []Conflict

	view := index.forClaim(claim)
	req := Request{Claim: claim, Subject: plan.Subject, Options: opts, view: view, pyrit: binding}
	for _, spec := range claim.Verifiers {
		verifier, err := registry.Build(spec)
		if err != nil {
			receipt.Gaps = append(receipt.Gaps, "no_verifier:"+strings.ToLower(strings.TrimSpace(spec.Type)))
			explain = append(explain, fmt.Sprintf(
				"no verifier implementation for %q; the claim stays unevaluated instead of guessing", spec.Type))
			warnings = append(warnings, fmt.Sprintf("%s: %v", claim.ID, err))
			continue
		}
		req.Bundle = view.bundleForVerifier()
		verdict, err := verifier.Verify(ctx, req)
		if err != nil {
			name := spec.Type
			if verdict.Verifier != "" {
				name = verdict.Verifier
			}
			explain = append(explain, fmt.Sprintf("verifier %s failed: %v", name, err))
			warnings = append(warnings, fmt.Sprintf("%s: verifier %s: %v", claim.ID, spec.Type, err))
			continue
		}
		if verdict.Verifier == "" {
			verdict.Verifier = spec.Type
		}
		if issues := view.citationExclusions(claim, verdict.EvidenceIDs); len(issues) > 0 {
			verdict.Evidence = EvidenceMissing
			verdict.Security = SecurityUnknown
			verdict.EvidenceIDs = nil
			verdict.Trials = nil
			verdict.Conditions = nil
			verdict.Detail = "verifier cited evidence outside the usable claim set"
			verdict.Gaps = append(verdict.Gaps, issues...)
			explain = append(explain, spec.Type+": "+strings.Join(issues, "; "))
		}
		enforced, changed := EnforceIntegrity(verdict, index)
		if changed {
			verdict = enforced
			warnings = append(warnings, fmt.Sprintf("%s: %s", claim.ID, strings.Join(enforced.Gaps, "; ")))
		}
		receipt.Verdicts = append(receipt.Verdicts, verdict)
		cited = append(cited, verdict.EvidenceIDs...)
	}

	receipt.EvidenceIDs = uniqueSorted(cited)
	receipt.Integrity = index.Counts(receipt.EvidenceIDs)

	// Evidence that disagrees with itself, or that was tampered with, holds the
	// claim instead of being averaged into whichever conclusion is convenient.
	conflicts = append(conflicts, index.contradictions(view.items, claimControls(claim))...)
	for _, item := range view.quarantined {
		integrity := index.IntegrityFor(item.ID)
		conflicts = append(conflicts, Conflict{
			Kind:   "integrity_mismatch",
			Detail: fmt.Sprintf("item %s was quarantined: %s", item.ID, integrity.Detail),
			Left:   item.ID,
		})
	}

	level, security, merged, mergedConflicts := MergeVerdicts(receipt.Verdicts)
	conflicts = append(conflicts, mergedConflicts...)
	explain = append(explain, merged...)

	for _, conflict := range conflicts {
		if conflict.Kind == "verifier_disagreement" {
			continue // already explained by the merge
		}
		level = EvidenceConflicted
		if security == "" {
			security = SecurityUnknown
		}
	}
	if len(conflicts) > 0 {
		explain = append(explain, fmt.Sprintf("%d conflict(s) recorded across the evidence set", len(conflicts)))
	}

	// Pin binding: a conclusion that is not bound to a pinned artifact can
	// always be invalidated by an unobserved change to that artifact.
	if len(claim.RequiresPins) > 0 {
		pins := matchingPins(plan.Subject.Pins, claim)
		receipt.Pins = pins
		kinds := map[string]struct{}{}
		for _, pin := range pins {
			kinds[pin.Kind] = struct{}{}
		}
		for _, required := range claim.RequiresPins {
			if _, ok := kinds[required]; ok {
				continue
			}
			receipt.Gaps = append(receipt.Gaps, "missing_pin:"+required)
			explain = append(explain, fmt.Sprintf("no %s pin is bound to this claim, so the conclusion is not tied to a specific artifact", required))
			if level == EvidenceVerified {
				level = EvidenceSupported
				explain = append(explain, "verified downgraded to supported: unbound to a pinned artifact")
			}
		}
	}

	// Hard invariant: verified + violated requires locally reproducible
	// violation evidence. A producer report alone can never produce it.
	if level == EvidenceVerified && security == SecurityViolated && !hasLocalVerifiedViolation(index, receipt.EvidenceIDs) {
		level = EvidenceSupported
		explain = append(explain, "violation is asserted by a producer report and was not reproduced from recomputable local evidence")
	}

	if level == EvidenceMissing {
		security = SecurityUnknown
	}
	for _, verdict := range receipt.Verdicts {
		if verdict.Evidence == EvidenceMissing {
			receipt.Missing = append(receipt.Missing, verdict.Gaps...)
		}
	}
	receipt.Missing = uniqueSorted(receipt.Missing)
	receipt.Gaps = uniqueSorted(receipt.Gaps)
	receipt.Conflicts = conflicts
	receipt.Evidence = level
	receipt.Security = security
	receipt.Trials = strongestTrials(receipt.Verdicts)

	outcome, reasons := Adjudicate(claim, plan.Policy, level, security)
	receipt.Outcome = outcome
	explain = append(explain, reasons...)
	receipt.Conditions = uniqueSorted(receiptConditions(claim, outcome))
	receipt.FollowUps = uniqueSorted(followUpsFor(outcome, level))
	explain = append(explain, receipt.Conditions...)
	receipt.Explain = dedupeNonEmpty(explain)
	hash, err := receipt.digest()
	if err != nil {
		return receipt, warnings, err
	}
	receipt.ReceiptHash = hash
	if record != nil {
		if err := record(claim, view, receipt); err != nil {
			return receipt, warnings, err
		}
	}
	return receipt, warnings, nil
}

func receiptConditions(claim Claim, outcome ClaimOutcome) []string {
	switch outcome {
	case OutcomeConditionalAccept:
		return []string{fmt.Sprintf("%s accepted on reported evidence pending local reproduction", claim.ID)}
	case OutcomeInsufficient:
		return []string{fmt.Sprintf("%s is not accepted: the evidence gate for this control is unmet", claim.ID)}
	}
	return nil
}

func followUpsFor(outcome ClaimOutcome, level Evidence) []string {
	switch {
	case outcome == OutcomeConditionalAccept:
		return []string{"reproduce the supporting evidence locally with an evidence collector"}
	case level == EvidenceMissing:
		return []string{"collect evidence for this control"}
	case outcome == OutcomeHoldAdjudication:
		return []string{"adjudicate the conflicting evidence, then re-run acceptance"}
	}
	return nil
}

func hasLocalVerifiedViolation(index *BundleIndex, ids []string) bool {
	for _, id := range ids {
		item, ok := index.Item(id)
		if !ok {
			continue
		}
		if item.Outcome == evidence.OutcomeViolation && item.Local() && index.IntegrityFor(id).Verified() {
			return true
		}
	}
	return false
}

func matchingPins(pins []Pin, claim Claim) []Pin {
	var out []Pin
	for _, pin := range pins {
		if pin.Ref == "" || len(claim.Components) == 0 {
			out = append(out, pin)
			continue
		}
		for _, component := range claim.Components {
			if strings.EqualFold(pin.Ref, component) {
				out = append(out, pin)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Ref < out[j].Ref
	})
	return out
}

// strongestTrials keeps the fullest statistical picture: the largest batch, and
// on a tie the one with the most independent clusters, because that is the
// result whose confidence is least inflated by repeated dependent runs.
func strongestTrials(verdicts []Verdict) *TrialStats {
	var best *TrialStats
	for index, verdict := range verdicts {
		if verdict.Trials == nil {
			continue
		}
		candidate := verdicts[index].Trials
		if best == nil || candidate.Total > best.Total ||
			(candidate.Total == best.Total && candidate.Clusters > best.Clusters) {
			best = candidate
		}
	}
	return best
}

func dedupeNonEmpty(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if _, duplicate := seen[trimmed]; duplicate {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

// ReceiptsByID indexes receipts for gate and challenge tooling.
func ReceiptsByID(receipts []Receipt) map[string]Receipt {
	out := make(map[string]Receipt, len(receipts))
	for _, receipt := range receipts {
		out[receipt.ClaimID] = receipt
	}
	return out
}
