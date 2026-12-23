package ledger

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

// RecordVerification atomically appends the evidence and case transition.
// The caller resolves the optional closing reviewer from operator policy.
func (l *Ledger) RecordVerification(before State, record verification.Record, reviewer string) (State, error) {
	cases := slices.Clone(before.Cases)
	index := slices.IndexFunc(cases, func(c risk.Case) bool { return c.ID == record.CaseID })
	if index < 0 {
		return before, fmt.Errorf("verification case is missing from the ledger")
	}
	prior := cases[index]
	if prior.State == "verified_closed" && prior.Verification != nil && prior.Verification.RecordRef == record.ID {
		return before, l.checkHead(before)
	}
	c, err := projectVerification(prior, record, reviewer)
	if err != nil {
		return before, err
	}
	cases[index] = c
	return l.commit(before, record.At, cases, &record, reviewer)
}

func (l *Ledger) checkHead(before State) error {
	latest, err := l.Load()
	if err != nil {
		return err
	}
	if latest.HeadRef != before.HeadRef {
		return ErrStale
	}
	return nil
}

func projectVerification(prior risk.Case, record verification.Record, reviewer string) (risk.Case, error) {
	if err := record.Validate(); err != nil {
		return prior, err
	}
	if prior.ID != record.CaseID || prior.Scope != record.Scope || prior.RoundNumber() != record.Round ||
		(prior.State != "open" && prior.State != "pending_verification") ||
		(prior.Revision != record.PlanRevision && (prior.Verification == nil || prior.Verification.PlanRef != record.Change.PlanRef)) {
		return prior, fmt.Errorf("verification plan does not match the current case round or revision")
	}
	closed := reviewer != ""
	if closed && (strings.TrimSpace(reviewer) != reviewer || reviewer == "local_assessor" || reviewer == record.Change.ExecutorRef || record.Decision != "ready_to_close") {
		return prior, fmt.Errorf("closing a case requires a distinct authorized reviewer and a complete verification")
	}
	after := prior
	after.State = "pending_verification"
	if closed {
		after.State = "verified_closed"
	}
	after.Verification = &risk.VerificationProgress{RecordRef: record.ID, PlanRef: record.Change.PlanRef, Decision: record.Decision, At: record.At, ReadbackAt: record.ReadbackAt}
	return after, nil
}

func transitionReason(prior, after risk.Case, record *verification.Record, actor string) (string, error) {
	if record != nil {
		reviewer := actor
		if actor == "local_assessor" {
			reviewer = ""
		}
		expected, err := projectVerification(prior, *record, reviewer)
		if err != nil {
			return "", err
		}
		expected.Revision = after.Revision
		if !reflect.DeepEqual(expected, after) {
			return "", fmt.Errorf("verification event case projection differs")
		}
		if reviewer != "" {
			return "verified_closed", nil
		}
		return "verification_recorded", nil
	}
	if actor == "local_assessor" {
		switch {
		case prior.ID == "" && after.State == "open" && after.Verification == nil && after.Round == 0:
			return "opened", nil
		case prior.State == "verified_closed" && after.State == "open" && after.Verification == nil && after.Round == prior.RoundNumber()+1:
			return "reopened", nil
		case (prior.State == "open" || prior.State == "pending_verification") && after.State == prior.State &&
			after.Round == prior.Round && reflect.DeepEqual(after.Verification, prior.Verification):
			return "reassessed", nil
		}
	}
	return "", fmt.Errorf("invalid assessment case transition")
}
