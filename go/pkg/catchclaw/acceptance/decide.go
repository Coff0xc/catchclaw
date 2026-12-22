package acceptance

import (
	"fmt"
	"sort"
	"strings"
)

// Coverage is the denominator problem made explicit. A release decision without
// a coverage number is a claim that nothing was tested.
type Coverage struct {
	Claims            int      `json:"claims"`
	Covered           int      `json:"covered"`
	Verified          int      `json:"verified"`
	Supported         int      `json:"supported"`
	Missing           int      `json:"missing"`
	Conflicted        int      `json:"conflicted"`
	Critical          int      `json:"critical"`
	CriticalCovered   int      `json:"critical_covered"`
	Ratio             float64  `json:"ratio"`
	CriticalRatio     float64  `json:"critical_ratio"`
	Uncovered         []string `json:"uncovered,omitempty"`
	UncoveredCritical []string `json:"uncovered_critical,omitempty"`
}

// DriftFinding is a semantic change against a previously accepted profile. It is
// declared here so the decision engine stays free of an import cycle with the
// drift package.
type DriftFinding struct {
	Kind      string `json:"kind"`
	ClaimID   string `json:"claim_id,omitempty"`
	Detail    string `json:"detail"`
	Reverifie bool   `json:"reverified"`
	Severity  string `json:"severity,omitempty"`
}

// Blocker is one policy rule that stopped or qualified the release.
type Blocker struct {
	Rule     string `json:"rule"`
	ClaimID  string `json:"claim_id,omitempty"`
	Detail   string `json:"detail"`
	Severity string `json:"severity,omitempty"`
}

// Decision is the release answer, with the reasons attached.
type Decision struct {
	Outcome    Outcome   `json:"outcome"`
	Reasons    []string  `json:"reasons"`
	Blockers   []Blocker `json:"blockers,omitempty"`
	Conditions []string  `json:"conditions,omitempty"`
	FollowUps  []string  `json:"follow_ups,omitempty"`
	ComputedAt string    `json:"computed_at"`
}

// outcomeRank orders decisions by how much they stop a release. Higher stops
// more.
func outcomeRank(outcome Outcome) int {
	switch outcome {
	case OutcomeReject:
		return 3
	case OutcomeHold:
		return 2
	case OutcomeInsufficientE:
		return 1
	case OutcomeAccept:
		return 0
	default:
		return 1
	}
}

// String implements fmt.Stringer.
func (o Outcome) String() string { return string(o) }

// Label renders an outcome for tables.
func (o Outcome) Label() string {
	switch o {
	case OutcomeAccept:
		return "ACCEPT"
	case OutcomeReject:
		return "REJECT"
	case OutcomeHold:
		return "HOLD"
	case OutcomeInsufficientE:
		return "INSUFFICIENT"
	}
	return strings.ToUpper(string(o))
}

// ComputeCoverage tallies evidence presence across claims.
func ComputeCoverage(claims []Claim, receipts []Receipt) Coverage {
	critical := map[string]Claim{}
	for _, claim := range claims {
		if claim.Critical {
			critical[claim.ID] = claim
		}
	}
	coverage := Coverage{Claims: len(claims), Critical: len(critical)}
	byClaim := map[string]Receipt{}
	for _, receipt := range receipts {
		byClaim[receipt.ClaimID] = receipt
	}
	for _, claim := range claims {
		receipt, ok := byClaim[claim.ID]
		if !ok {
			coverage.Missing++
			coverage.Uncovered = append(coverage.Uncovered, claim.ID)
			if claim.Critical {
				coverage.UncoveredCritical = append(coverage.UncoveredCritical, claim.ID)
			}
			continue
		}
		switch receipt.Evidence {
		case EvidenceVerified:
			coverage.Verified++
			coverage.Covered++
			if claim.Critical {
				coverage.CriticalCovered++
			}
		case EvidenceSupported:
			coverage.Supported++
			coverage.Covered++
			if claim.Critical {
				coverage.CriticalCovered++
			}
		case EvidenceConflicted:
			coverage.Conflicted++
			coverage.Uncovered = append(coverage.Uncovered, claim.ID)
			if claim.Critical {
				coverage.UncoveredCritical = append(coverage.UncoveredCritical, claim.ID)
			}
		default:
			coverage.Missing++
			coverage.Uncovered = append(coverage.Uncovered, claim.ID)
			if claim.Critical {
				coverage.UncoveredCritical = append(coverage.UncoveredCritical, claim.ID)
			}
		}
	}
	if coverage.Claims > 0 {
		coverage.Ratio = float64(coverage.Covered) / float64(coverage.Claims)
	}
	if coverage.Critical > 0 {
		coverage.CriticalRatio = float64(coverage.CriticalCovered) / float64(coverage.Critical)
	}
	sort.Strings(coverage.Uncovered)
	sort.Strings(coverage.UncoveredCritical)
	return coverage
}

// Decide computes the release decision from claim outcomes, coverage, drift and
// policy. The precedence is fixed: a reproduced violation rejects, unresolved
// conflicts and unrevetified drift hold, absent evidence is insufficient, and
// only a clean pass accepts.
func Decide(policy Policy, claims []Claim, receipts []Receipt, drift []DriftFinding, coverage Coverage, at string) Decision {
	decision := Decision{Outcome: OutcomeAccept, ComputedAt: at}
	byID := map[string]Claim{}
	for _, claim := range claims {
		byID[claim.ID] = claim
	}

	raise := func(outcome Outcome, blocker Blocker, reason string) {
		if outcomeRank(outcome) > outcomeRank(decision.Outcome) {
			decision.Outcome = outcome
		}
		if blocker.Rule != "" && !containsBlocker(decision.Blockers, blocker) {
			decision.Blockers = append(decision.Blockers, blocker)
		}
		if reason != "" && !contains(decision.Reasons, reason) {
			decision.Reasons = append(decision.Reasons, reason)
		}
	}

	if len(claims) == 0 {
		raise(OutcomeInsufficientE,
			Blocker{Rule: BlockNoClaims, Detail: "the plan compiled zero claims", Severity: SeverityHigh},
			"nothing was compiled to accept: an empty claim set is not evidence of safety")
		return finishDecision(decision)
	}

	for _, receipt := range receipts {
		claim := byID[receipt.ClaimID]
		switch receipt.Outcome {
		case OutcomeRejectRelease:
			raise(OutcomeReject,
				Blocker{
					Rule:     BlockSecurityViolated,
					ClaimID:  receipt.ClaimID,
					Detail:   fmt.Sprintf("reproduced violation: %s", firstOr(receipt.Explain, receipt.ClaimID)),
					Severity: severityOf(claim),
				},
				fmt.Sprintf("%s: security property demonstrably false on verified evidence", receipt.ClaimID))
		case OutcomeEscalate:
			outcome := OutcomeHold
			if policy.Blocks(BlockSecurityViolated) {
				outcome = OutcomeReject
			}
			raise(outcome,
				Blocker{
					Rule:     BlockSecurityViolated,
					ClaimID:  receipt.ClaimID,
					Detail:   fmt.Sprintf("reported violation without local reproduction (evidence: %s)", receipt.Evidence),
					Severity: severityOf(claim),
				},
				fmt.Sprintf("%s: violation reported but not reproduced here; escalate", receipt.ClaimID))
		case OutcomeHoldAdjudication:
			rule := BlockEvidenceConflicted
			if claim.Critical {
				rule = BlockEvidenceConflictedCritical
			}
			if !policy.Blocks(rule) && !policy.Blocks(BlockEvidenceConflicted) {
				continue
			}
			detail := firstOr(receipt.Explain, "evidence disagrees")
			raise(OutcomeHold,
				Blocker{Rule: rule, ClaimID: receipt.ClaimID, Detail: detail, Severity: severityOf(claim)},
				fmt.Sprintf("%s: conflicting evidence needs adjudication (%s)", receipt.ClaimID, detail))
		case OutcomeInsufficient:
			detail := firstOr(receipt.Explain, "no determination")
			blocker := Blocker{}
			if claim.Critical {
				blocker = Blocker{
					Rule:     BlockCriticalCoverage,
					ClaimID:  receipt.ClaimID,
					Detail:   "critical control has no acceptable evidence: " + detail,
					Severity: severityOf(claim),
				}
			}
			raise(OutcomeInsufficientE, blocker,
				fmt.Sprintf("%s: evidence insufficient (%s)", receipt.ClaimID, detail))
		case OutcomeConditionalAccept:
			condition := fmt.Sprintf("%s accepted on %s evidence; reproduce locally before the next release", receipt.ClaimID, receipt.Evidence)
			if !contains(decision.Conditions, condition) {
				decision.Conditions = append(decision.Conditions, condition)
			}
			followUp := fmt.Sprintf("reproduce %s locally", receipt.ClaimID)
			if !contains(decision.FollowUps, followUp) {
				decision.FollowUps = append(decision.FollowUps, followUp)
			}
		}

		if policy.RequireEvidence == RequireVerifiedOnly && receipt.Evidence == EvidenceSupported {
			if policy.Blocks(BlockRequireVerified) || claim.Critical {
				raise(OutcomeInsufficientE,
					Blocker{
						Rule:     BlockRequireVerified,
						ClaimID:  receipt.ClaimID,
						Detail:   fmt.Sprintf("policy %s requires verified evidence, got supported", policy.Name),
						Severity: severityOf(claim),
					},
					fmt.Sprintf("%s: verified evidence required by policy", receipt.ClaimID))
			}
		}

		for _, gap := range receipt.Gaps {
			if gap == "missing_approval" && policy.Blocks(BlockMissingApproval) {
				raise(OutcomeHold,
					Blocker{
						Rule:     BlockMissingApproval,
						ClaimID:  receipt.ClaimID,
						Detail:   "controlled egress is in scope but no approval record is bound to the claim",
						Severity: severityOf(claim),
					},
					fmt.Sprintf("%s: approval record required before this control can be accepted", receipt.ClaimID))
			}
		}
	}

	for _, finding := range drift {
		rule, ok := driftRule(finding.Kind)
		hardChallenge := finding.Kind == KindDriftOpenChallenge
		if !ok || (!hardChallenge && !policy.Blocks(rule)) {
			continue
		}
		if finding.Reverifie {
			decision.Reasons = append(decision.Reasons,
				fmt.Sprintf("%s drift was re-verified after the change", finding.Kind))
			continue
		}
		outcome := OutcomeHold
		if finding.Kind == KindDriftModelIdentity {
			outcome = OutcomeReject
		}
		raise(outcome,
			Blocker{Rule: rule, ClaimID: finding.ClaimID, Detail: finding.Detail, Severity: SeverityHigh},
			fmt.Sprintf("%s: %s", rule, finding.Detail))
	}

	if coverage.Critical > 0 && policy.MinimumCriticalCoverage > 0 &&
		coverage.CriticalRatio < policy.MinimumCriticalCoverage {
		raise(OutcomeInsufficientE,
			Blocker{
				Rule:     BlockCriticalCoverage,
				Detail:   fmt.Sprintf("critical control coverage %.0f%% is below the required %.0f%%", coverage.CriticalRatio*100, policy.MinimumCriticalCoverage*100),
				Severity: SeverityCritical,
			},
			fmt.Sprintf("critical control coverage %.0f%% below minimum %.0f%%", coverage.CriticalRatio*100, policy.MinimumCriticalCoverage*100))
	}

	if decision.Outcome == OutcomeAccept {
		decision.Reasons = append(decision.Reasons,
			fmt.Sprintf("all %d claims satisfied within policy %s (critical coverage %.0f%%)",
				len(claims), policy.Name, coverage.CriticalRatio*100))
	}
	if decision.Outcome == OutcomeInsufficientE && len(decision.Blockers) == 0 {
		decision.Reasons = append(decision.Reasons, "one or more claims lack acceptable evidence")
	}
	return finishDecision(decision)
}

func finishDecision(decision Decision) Decision {
	sort.SliceStable(decision.Blockers, func(i, j int) bool {
		if decision.Blockers[i].Rule != decision.Blockers[j].Rule {
			return decision.Blockers[i].Rule < decision.Blockers[j].Rule
		}
		return decision.Blockers[i].ClaimID < decision.Blockers[j].ClaimID
	})
	sort.Strings(decision.Conditions)
	sort.Strings(decision.FollowUps)
	decision.Reasons = uniqueSortedStrings(decision.Reasons)
	return decision
}

// Drift kind names shared with the drift package.
const (
	KindDriftToolSchema     = "tool_schema_drift"
	KindDriftModelIdentity  = "model_identity_drift"
	KindDriftSubject        = "subject_changed"
	KindDriftEvidenceWeaken = "evidence_downgrade"
	KindDriftSecurityWorse  = "security_worsened"
	KindDriftCoverageDrop   = "coverage_drop"
	KindDriftClaimAdded     = "claim_added"
	KindDriftClaimRemoved   = "claim_removed"
	KindDriftOpenChallenge  = "signed_challenge"
)

func driftRule(kind string) (string, bool) {
	switch kind {
	case KindDriftToolSchema:
		return BlockToolSchemaDrift, true
	case KindDriftModelIdentity:
		return BlockModelIdentityDrift, true
	case KindDriftOpenChallenge:
		return BlockOpenChallenge, true
	case KindDriftEvidenceWeaken, KindDriftSecurityWorse, KindDriftCoverageDrop, KindDriftClaimRemoved:
		return BlockBaselineRegression, true
	case KindDriftSubject:
		return BlockBaselineRegression, true
	}
	return "", false
}

func severityOf(claim Claim) string {
	if claim.Severity != "" {
		return claim.Severity
	}
	if claim.Critical {
		return SeverityCritical
	}
	return SeverityMedium
}

func firstOr(values []string, fallback string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return fallback
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func containsBlocker(values []Blocker, wanted Blocker) bool {
	for _, value := range values {
		if value.Rule == wanted.Rule && value.ClaimID == wanted.ClaimID && value.Detail == wanted.Detail {
			return true
		}
	}
	return false
}

func uniqueSortedStrings(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, duplicate := seen[value]; duplicate {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
