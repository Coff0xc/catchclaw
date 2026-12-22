package acceptance

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// GateReport is the release-gate answer: the profile's own decision, what changed
// since the last accepted version, and the final verdict with every blocker named.
type GateReport struct {
	Schema             string         `json:"schema"`
	GeneratedAt        string         `json:"generated_at"`
	ProfileID          string         `json:"profile_id"`
	PolicyName         string         `json:"policy_name"`
	Subject            string         `json:"subject"`
	BaselineID         string         `json:"baseline_profile_id,omitempty"`
	BaselineDecision   *Decision      `json:"baseline_decision,omitempty"`
	AcceptanceDecision Decision       `json:"acceptance_decision"`
	Drift              []DriftFinding `json:"drift,omitempty"`
	Challenges         []Challenge    `json:"challenges,omitempty"`
	Final              Decision       `json:"final_decision"`
	Explain            []string       `json:"explain"`
	Signature          *Signature     `json:"signature,omitempty"`
	Notes              string         `json:"notes,omitempty"`
}

// Gate recomputes the release decision with drift findings and signed challenges
// in scope. Acceptance alone answers "does the evidence support this version?"; the
// gate answers "may it ship, given what changed and who objected?".
//
// Challenges may come from the profile itself or be handed in as separate signed
// documents. A challenge that was filed after the profile was generated stays
// unresolved until the profile is regenerated, which is the point.
func Gate(profile *Profile, findings []DriftFinding, extra []Challenge, at string) (*GateReport, error) {
	if profile == nil {
		return nil, fmt.Errorf("%w: profile is required", ErrProfile)
	}
	if err := profile.CheckIntegrity(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProfile, err)
	}
	if err := VerifyEmbeddedSignature(profile); err != nil {
		return nil, fmt.Errorf("%w: profile must have a valid Ed25519 signature: %v", ErrProfile, err)
	}
	if at == "" {
		at = nowLabel()
	}
	challenges := append([]Challenge{}, profile.Challenges...)
	challenges = append(challenges, extra...)
	for index := range challenges {
		if err := VerifyEmbeddedSignature(&challenges[index]); err != nil {
			return nil, fmt.Errorf("%w: challenge %s has no valid signature: %v", ErrProfile, challenges[index].ClaimID, err)
		}
	}
	report := &GateReport{
		Schema:             GateSchema,
		GeneratedAt:        at,
		ProfileID:          profile.ProfileID,
		PolicyName:         profile.Policy.Name,
		Subject:            profile.Subject.Name + " " + profile.Subject.Version,
		AcceptanceDecision: profile.Decision,
		Challenges:         challenges,
	}
	combined := append([]DriftFinding{}, findings...)
	combined = append(combined, challengeFindings(profile, challenges)...)
	report.Drift = combined

	coverage := ComputeCoverage(profile.Claims, profile.Receipts)
	decision := Decide(profile.Policy, profile.Claims, profile.Receipts, combined, coverage, at)
	if outcomeRank(profile.Decision.Outcome) > outcomeRank(decision.Outcome) {
		// The profile already knew something worse than the gate can see.
		decision.Outcome = profile.Decision.Outcome
		decision.Blockers = append(decision.Blockers, profile.Decision.Blockers...)
		decision.Reasons = append(decision.Reasons, profile.Decision.Reasons...)
		decision.Reasons = uniqueSortedStrings(decision.Reasons)
	}
	report.Final = decision
	report.Explain = explainGate(report)
	return report, nil
}

// challengeFindings turns challenges into gate findings. A challenge that predates
// the profile means the maintainer re-ran acceptance after it was filed; one that
// postdates it is unresolved.
func challengeFindings(profile *Profile, challenges []Challenge) []DriftFinding {
	var findings []DriftFinding
	for _, challenge := range challenges {
		switch challenge.Verdict {
		case ChallengeRefutes, ChallengeDisagrees:
			severity := SeverityHigh
			if challenge.Verdict == ChallengeDisagrees {
				severity = SeverityMedium
			}
			current, hasReceipt := profile.Receipt(challenge.ClaimID)
			reverified := hasReceipt && challenge.ReceiptHash != "" && current.ReceiptHash != challenge.ReceiptHash &&
				!parseTime(profile.GeneratedAt).IsZero() && !parseTime(challenge.CreatedAt).IsZero() &&
				parseTime(profile.GeneratedAt).After(parseTime(challenge.CreatedAt))
			findings = append(findings, DriftFinding{
				Kind:      KindDriftOpenChallenge,
				ClaimID:   challenge.ClaimID,
				Detail:    fmt.Sprintf("%s challenges %s: %s", challenge.Verdict, challenge.Actor, challenge.Summary),
				Reverifie: reverified,
				Severity:  severity,
			})
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].ClaimID != findings[j].ClaimID {
			return findings[i].ClaimID < findings[j].ClaimID
		}
		return findings[i].Detail < findings[j].Detail
	})
	return findings
}

func parseTime(value string) time.Time {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return time.Time{}
	}
	if parsed, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return parsed
	}
	return time.Time{}
}

func nowLabel() string { return time.Now().UTC().Format(time.RFC3339) }

func explainGate(report *GateReport) []string {
	var lines []string
	lines = append(lines, fmt.Sprintf("acceptance decision: %s", report.AcceptanceDecision.Outcome.Label()))
	if report.BaselineID != "" {
		lines = append(lines, fmt.Sprintf("compared against accepted profile %s", evidence.ShortHash(report.BaselineID)))
	}
	for _, finding := range report.Drift {
		status := "unresolved"
		if finding.Reverifie {
			status = "re-verified"
		}
		lines = append(lines, fmt.Sprintf("drift[%s] %s: %s (%s)", finding.Kind, finding.ClaimID, finding.Detail, status))
	}
	if len(report.Challenges) > 0 {
		var confirms, refutes int
		for _, challenge := range report.Challenges {
			switch challenge.Verdict {
			case ChallengeConfirms:
				confirms++
			case ChallengeRefutes, ChallengeDisagrees:
				refutes++
			}
		}
		lines = append(lines, fmt.Sprintf("community challenges: %d confirm, %d dispute", confirms, refutes))
	}
	lines = append(lines, fmt.Sprintf("gate decision: %s", report.Final.Outcome.Label()))
	for _, blocker := range report.Final.Blockers {
		lines = append(lines, "blocker: ["+blocker.Rule+"] "+blocker.ClaimID+" "+blocker.Detail)
	}
	return lines
}
