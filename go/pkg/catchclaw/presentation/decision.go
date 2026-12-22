// Package presentation produces language-independent decision messages from
// structured decision fields. Signed records retain their original text.
package presentation

import "github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"

const decisionFactsSchema = "catchclaw.decision-facts/v1"

// DecisionFacts is a display sidecar tied to the subject profile. Readers
// should use the signed profile and gate result as the decision record.
type DecisionFacts struct {
	Schema    string             `json:"schema"`
	ProfileID string             `json:"profile_id"`
	Outcome   acceptance.Outcome `json:"outcome"`
	Messages  []Message          `json:"messages"`
}

type Message struct {
	ReasonCode   string   `json:"reason_code"`
	MessageKey   string   `json:"message_key"`
	Params       any      `json:"params"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
}

type outcomeParams struct {
	Outcome acceptance.Outcome `json:"outcome"`
}

type blockerParams struct {
	Rule     string `json:"rule"`
	ClaimID  string `json:"claim_id"`
	Severity string `json:"severity"`
}

// FromDecision reads the profile and decision without modifying either.
func FromDecision(profile acceptance.Profile, decision acceptance.Decision) DecisionFacts {
	facts := DecisionFacts{
		Schema:    decisionFactsSchema,
		ProfileID: profile.ProfileID,
		Outcome:   decision.Outcome,
		Messages: []Message{{
			ReasonCode: "RELEASE_DECISION",
			MessageKey: "decision.outcome",
			Params:     outcomeParams{Outcome: decision.Outcome},
		}},
	}
	evidenceByClaim := make(map[string][]string, len(profile.Receipts))
	for _, receipt := range profile.Receipts {
		evidenceByClaim[receipt.ClaimID] = receipt.EvidenceIDs
	}
	for _, blocker := range decision.Blockers {
		facts.Messages = append(facts.Messages, Message{
			ReasonCode: "RELEASE_BLOCKER",
			MessageKey: "decision.blocker",
			Params: blockerParams{
				Rule:     blocker.Rule,
				ClaimID:  blocker.ClaimID,
				Severity: blocker.Severity,
			},
			EvidenceRefs: append([]string(nil), evidenceByClaim[blocker.ClaimID]...),
		})
	}
	return facts
}
