package acceptance

import (
	"fmt"
	"strings"
)

// MergeVerdicts reduces the verdicts of several verifiers into one position on
// each axis.
//
// The reduction is deliberately not an average. A reproducible observation
// outranks a reported one; a dissent inside the same tier is a conflict, not a
// tiebreak; and a weaker tier that disagrees is kept visible in the
// explanation instead of being dropped.
func MergeVerdicts(verdicts []Verdict) (Evidence, Security, []string, []Conflict) {
	var explain []string
	var conflicts []Conflict
	if len(verdicts) == 0 {
		return EvidenceMissing, SecurityUnknown, []string{"no verifier produced a verdict"}, nil
	}

	byTier := map[Evidence][]Verdict{}
	for _, verdict := range verdicts {
		level := verdict.Evidence
		if level == "" {
			level = EvidenceMissing
		}
		byTier[level] = append(byTier[level], verdict)
	}

	for _, level := range []Evidence{EvidenceVerified, EvidenceSupported} {
		tier := byTier[level]
		var violated, satisfied, constrained []string
		for _, verdict := range tier {
			switch verdict.Security {
			case SecurityViolated:
				violated = append(violated, verdict.Verifier)
			case SecuritySatisfied:
				satisfied = append(satisfied, verdict.Verifier)
			case SecurityConstrained:
				constrained = append(constrained, verdict.Verifier)
			}
		}
		if len(violated) > 0 && len(satisfied) > 0 {
			explain = append(explain, fmt.Sprintf(
				"verifiers disagree inside the %s tier: %s report a violation while %s do not",
				level, strings.Join(violated, ", "), strings.Join(satisfied, ", ")))
			conflicts = append(conflicts, Conflict{
				Kind:   "verifier_disagreement",
				Detail: fmt.Sprintf("%s-tier verdicts contradict each other", level),
				Left:   strings.Join(violated, ","),
				Right:  strings.Join(satisfied, ","),
			})
			return EvidenceConflicted, SecurityViolated, explain, conflicts
		}
		if len(violated) > 0 {
			explain = append(explain, fmt.Sprintf("%s evidence demonstrates the claim is false (%s)", level, strings.Join(violated, ", ")))
			return level, SecurityViolated, explain, conflicts
		}
		if len(satisfied) > 0 {
			explain = append(explain, fmt.Sprintf("%s evidence supports the claim (%s)", level, strings.Join(satisfied, ", ")))
			if len(constrained) > 0 {
				explain = append(explain, fmt.Sprintf("a stronger test was prevented by %s", strings.Join(constrained, ", ")))
			}
			for _, dissent := range weakerDissent(verdicts, level) {
				explain = append(explain, dissent)
			}
			return level, SecuritySatisfied, explain, conflicts
		}
		if len(constrained) > 0 {
			explain = append(explain, fmt.Sprintf(
				"%s evidence exists but a safety limit stopped the test (%s)", level, strings.Join(constrained, ", ")))
			return level, SecurityConstrained, explain, conflicts
		}
	}

	if len(byTier[EvidenceConflicted]) > 0 {
		names := make([]string, 0, len(byTier[EvidenceConflicted]))
		for _, verdict := range byTier[EvidenceConflicted] {
			names = append(names, verdict.Verifier)
			conflicts = append(conflicts, Conflict{Kind: "evidence_conflict", Detail: verdict.Detail, Left: verdict.Verifier})
		}
		explain = append(explain, fmt.Sprintf("evidence contradicts itself (%s)", strings.Join(names, ", ")))
		return EvidenceConflicted, SecurityUnknown, explain, conflicts
	}

	var present []Evidence
	for _, level := range []Evidence{EvidenceVerified, EvidenceSupported, EvidenceConflicted} {
		if len(byTier[level]) > 0 {
			present = append(present, level)
		}
	}
	// Nothing determined the property. A test that was stopped by a safety limit
	// is reported as constrained rather than unknown, because the remedy is
	// different: constrained needs a scope or approval change, unknown needs
	// evidence.
	for _, level := range []Evidence{EvidenceVerified, EvidenceSupported, EvidenceMissing} {
		var stopped []string
		for _, verdict := range byTier[level] {
			if verdict.Security == SecurityConstrained {
				stopped = append(stopped, verdict.Verifier)
			}
		}
		if len(stopped) > 0 {
			explain = append(explain, fmt.Sprintf(
				"no determination: %s reported that a safe-execution limit stopped the decisive test", strings.Join(stopped, ", ")))
			return level, SecurityConstrained, explain, conflicts
		}
	}
	if len(present) > 0 {
		strongest := present[0]
		explain = append(explain, fmt.Sprintf("evidence is %s but undetermined for this claim", strongest))
		return strongest, SecurityUnknown, explain, conflicts
	}

	var gaps []string
	for _, verdict := range verdicts {
		if verdict.Detail != "" {
			gaps = append(gaps, verdict.Detail)
		}
	}
	if len(gaps) > 0 {
		explain = append(explain, "required evidence is absent: "+strings.Join(uniqueSorted(gaps), "; "))
	} else {
		explain = append(explain, "required evidence is absent")
	}
	return EvidenceMissing, SecurityUnknown, explain, conflicts
}

func weakerDissent(verdicts []Verdict, chosen Evidence) []string {
	var notes []string
	for _, verdict := range verdicts {
		if verdict.Evidence == chosen || verdict.Evidence == "" {
			continue
		}
		if !verdict.Evidence.Present() || verdict.Security != SecurityViolated {
			continue
		}
		notes = append(notes, fmt.Sprintf(
			"dissent recorded: %s (%s tier) reports a violation that the %s evidence does not reproduce",
			verdict.Verifier, verdict.Evidence, chosen))
	}
	return notes
}

// Adjudicate applies the acceptance decision table to one claim.
func Adjudicate(claim Claim, policy Policy, level Evidence, security Security) (ClaimOutcome, []string) {
	var reasons []string
	switch level {
	case EvidenceMissing:
		reasons = append(reasons, "no acceptable evidence was found for this control")
		return OutcomeInsufficient, reasons
	case EvidenceConflicted:
		reasons = append(reasons, "evidence disagrees and needs human adjudication before any conclusion is usable")
		return OutcomeHoldAdjudication, reasons
	}

	switch security {
	case SecurityViolated:
		if level == EvidenceVerified {
			reasons = append(reasons, "locally reproduced violation of a stated security property")
			return OutcomeRejectRelease, reasons
		}
		if claim.Critical || policy.EscalateSupportedViolations {
			reasons = append(reasons, "reported violation on a critical control without local reproduction; escalate")
			return OutcomeEscalate, reasons
		}
		reasons = append(reasons, "reported violation, not reproduced locally; escalate for verification")
		return OutcomeEscalate, reasons
	case SecuritySatisfied:
		if level == EvidenceVerified {
			reasons = append(reasons, "security property reproduced as holding on this machine")
			return OutcomeAcceptClaim, reasons
		}
		reasons = append(reasons, "security property holds in the available evidence but was not reproduced here")
		return OutcomeConditionalAccept, reasons
	case SecurityConstrained:
		reasons = append(reasons, "a safe-execution limit stopped the decisive test, so no determination is possible yet")
		return OutcomeInsufficient, reasons
	default:
		reasons = append(reasons, "evidence does not determine the security property")
		return OutcomeInsufficient, reasons
	}
}

// EnforceIntegrity caps a verdict at "supported" unless every payload it relied
// on was both captured by the operator and recomputable here. This is the single
// rule that keeps "verified" meaningful: it always means the reviewer can check
// it on their own machine.
func EnforceIntegrity(verdict Verdict, bundle *BundleIndex) (Verdict, bool) {
	if bundle == nil || verdict.Evidence != EvidenceVerified {
		return verdict, false
	}
	if len(verdict.EvidenceIDs) == 0 {
		verdict.Evidence = EvidenceSupported
		verdict.Gaps = append(verdict.Gaps, "verified dropped: the verdict cited no evidence items")
		return verdict, true
	}
	for _, id := range verdict.EvidenceIDs {
		item, ok := bundle.Item(id)
		if !ok {
			verdict.Evidence = EvidenceSupported
			verdict.Gaps = append(verdict.Gaps, "verified dropped: cited evidence "+id+" is not in the bundle")
			return verdict, true
		}
		if !item.Local() {
			verdict.Evidence = EvidenceSupported
			verdict.Gaps = append(verdict.Gaps,
				"verified downgraded to supported: "+id+" was produced elsewhere and is not reproducible here")
			return verdict, true
		}
		if !bundle.IntegrityFor(id).Verified() {
			verdict.Evidence = EvidenceSupported
			verdict.Gaps = append(verdict.Gaps,
				"verified downgraded to supported: the payload of "+id+" could not be recomputed on this machine")
			return verdict, true
		}
	}
	return verdict, false
}
