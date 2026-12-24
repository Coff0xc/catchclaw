package risk

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	StateOpen       = "open"
	StatePending    = "pending_verification"
	StateClosed     = "verified_closed"
	StateMonitoring = "monitoring"

	Confirmed = "confirmed"
	Clear     = "clear"
	Unknown   = "unknown"
)

// Signal describes one observation for an already resolved case identity.
// A review includes its own readback, so observation and verification may
// describe the very same instant using two different vocabularies.
// Facts identifies the material configuration, not its report or source file.
type Signal struct {
	At, KnownAt, ObservedAt  time.Time
	Observation, Risk, Facts string
	Verification, ChangeRef  string
	AppliedAt                time.Time
}

// Projection is derived from evidence. No imported report can perform the
// operator decision to close a case. Verification is the most recent review,
// whose recommendation may have been superseded by a later observation.
type Projection struct {
	Observation      string `json:"observation"`
	Risk             string `json:"risk"`
	State            string `json:"state"`
	Verification     string `json:"verification,omitempty"`
	Reason           string `json:"reason"`
	Round            uint64 `json:"round"`
	CloseRecommended bool   `json:"close_recommended"`
	Conflict         bool   `json:"conflict"`
}

// ReviewState is the single boundary between a kernel recommendation and a
// recorded closure. The caller must resolve the reviewer from trusted policy.
func ReviewState(decision, reviewer, executor string) (string, error) {
	if reviewer == "" {
		return StatePending, nil
	}
	if strings.TrimSpace(reviewer) != reviewer || reviewer == "local_assessor" || reviewer == executor || decision != "ready_to_close" {
		return "", fmt.Errorf("closing a case requires a distinct authorized reviewer and a complete verification")
	}
	return StateClosed, nil
}

func recursAfter(observedAt, verifiedAt time.Time) bool {
	return !observedAt.IsZero() && observedAt.After(verifiedAt)
}

type projection struct {
	Projection
	decision, unresolved, verifiedFacts string
	verifiedAt, reopenedAt              time.Time
}

// Project folds signals in effective time, then knowledge time. The second
// return value is the headline decision used by legacy workbench consumers.
func Project(signals []Signal) (Projection, string) {
	history := slices.Clone(signals)
	slices.SortFunc(history, func(a, b Signal) int {
		return cmp.Or(a.At.Compare(b.At), a.KnownAt.Compare(b.KnownAt))
	})
	p := projection{Projection: Projection{Round: 1, State: StatePending, Risk: Unknown, Reason: "evidence_incomplete"}, decision: "needs_evidence"}
	for len(history) > 0 {
		end := 1
		for end < len(history) && history[end].At.Equal(history[0].At) && history[end].KnownAt.Equal(history[0].KnownAt) {
			end++
		}
		p.apply(history[:end])
		history = history[end:]
	}
	return p.Projection, p.decision
}

// Merge compatible readbacks before applying any transition. A matching
// review adds independent evidence. Two contrary reviews or different
// effective revisions must never be resolved by file or arrival order.
func reconcileCutoff(group []Signal) (Signal, bool) {
	result := group[0]
	conflict := false
	for _, s := range group[1:] {
		if s.Observation != result.Observation || s.Risk != result.Risk || s.Facts != result.Facts {
			conflict = true
		}
		if s.Verification != "" {
			if result.Verification != "" && (s.Verification != result.Verification || s.ChangeRef != result.ChangeRef || !s.AppliedAt.Equal(result.AppliedAt)) {
				conflict = true
			}
			result.Verification, result.ChangeRef, result.AppliedAt = s.Verification, s.ChangeRef, s.AppliedAt
		}
		if s.ObservedAt.After(result.ObservedAt) {
			result.ObservedAt = s.ObservedAt
		}
	}
	return result, conflict
}

func (p *projection) apply(group []Signal) {
	s, conflict := reconcileCutoff(group)
	wasRecommended := p.CloseRecommended
	p.Observation, p.Conflict, p.CloseRecommended = s.Observation, conflict, false
	p.State, p.Risk, p.Reason, p.decision = StatePending, Unknown, "evidence_incomplete", "needs_evidence"
	if conflict {
		p.Observation, p.Reason, p.decision = "conflicting_reports", "conflicting_reports", "conflicting_reports"
		p.unresolved = "conflicting_reports"
		if s.Verification != "" {
			p.Verification = "conflicting_reports"
		}
		return
	}
	if s.Verification != "" {
		p.Verification = s.Verification
		switch s.Verification {
		case "ready_to_close":
			if s.Risk != Clear || s.Facts == "" || s.ChangeRef == "" || s.AppliedAt.IsZero() ||
				!s.ObservedAt.After(s.AppliedAt) || s.ObservedAt.After(s.At) {
				return
			}
			if !p.reopenedAt.IsZero() && !s.AppliedAt.After(p.reopenedAt) {
				p.Reason = "stale_review"
				if p.unresolved == "reopened" {
					p.Risk, p.decision = Confirmed, p.unresolved
				}
				return
			}
			p.verifiedAt, p.verifiedFacts, p.unresolved = s.At, s.Facts, ""
			p.Risk, p.Reason, p.decision, p.CloseRecommended = Clear, "verification_passed", "ready_to_close", true
			return
		case "failed":
			p.Risk, p.Reason, p.decision, p.unresolved = Confirmed, "verification_failed", "failed", "failed"
			return
		case "reopened":
			if s.Risk != Confirmed {
				return
			}
		default:
			return
		}
	}
	switch s.Risk {
	case Confirmed:
		if !p.verifiedAt.IsZero() && !recursAfter(s.ObservedAt, p.verifiedAt) {
			p.Reason = "stale_review"
			return
		}
		p.State, p.Risk = StateOpen, Confirmed
		if !p.verifiedAt.IsZero() || (s.Verification == "reopened" && p.reopenedAt.IsZero()) {
			p.Round++
			p.reopenedAt = s.At
			p.verifiedAt = time.Time{}
		}
		if !p.reopenedAt.IsZero() {
			p.decision, p.Reason = "reopened", "risk_recurred"
		} else {
			p.decision, p.Reason = s.Observation, "risk_confirmed"
		}
		p.unresolved = p.decision
	case Clear:
		switch {
		case p.unresolved == "conflicting_reports":
			p.Conflict, p.Reason, p.decision = true, p.unresolved, p.unresolved
		case p.unresolved != "":
			p.Risk, p.Reason, p.decision = Confirmed, "verification_required", p.unresolved
		case wasRecommended && p.verifiedFacts != "" && p.verifiedFacts == s.Facts:
			p.Risk, p.Reason, p.decision, p.CloseRecommended = Clear, "verification_passed", "ready_to_close", true
		case !p.verifiedAt.IsZero():
			p.Reason = "verification_required"
		default:
			p.State, p.Risk, p.Reason, p.decision = StateMonitoring, Clear, "observation_clear", s.Observation
		}
	default:
		if s.Observation == "unknown" {
			p.decision = "unknown"
		}
	}
}
