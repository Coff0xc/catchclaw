package reviewsummary

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

// The export contains no identifiers, explanations, hashes or raw labels.
// A number refers to the one-based position in the signed candidate plan.
type check struct {
	Number   int                     `json:"number"`
	Kind     string                  `json:"kind"`
	Evidence acceptance.Evidence     `json:"evidence"`
	Security acceptance.Security     `json:"security"`
	Outcome  acceptance.ClaimOutcome `json:"outcome"`
	Blocked  bool                    `json:"blocked"`
	Missing  bool                    `json:"missing"`
	Actions  []string                `json:"actions"`
}

type counts struct {
	Checks        int `json:"checks"`
	Verified      int `json:"verified"`
	Supported     int `json:"supported"`
	Missing       int `json:"missing"`
	Conflicted    int `json:"conflicted"`
	Challenges    int `json:"challenges"`
	Blockers      int `json:"blockers"`
	ScopeBlockers int `json:"scope_blockers"`
	NeedsEvidence int `json:"needs_evidence"`
	Impacted      int `json:"impacted"`
	Omitted       int `json:"omitted"`
}

type summary struct {
	Schema      string             `json:"schema"`
	Scope       string             `json:"scope"`
	Final       acceptance.Outcome `json:"final"`
	Candidate   acceptance.Outcome `json:"candidate"`
	Counts      counts             `json:"counts"`
	Reasons     []string           `json:"reasons"`
	Impacted    []check            `json:"impacted"`
	Limitations []string           `json:"limitations"`
	Reviews     []reviewState      `json:"challenge_reviews,omitempty"`
}

func category(c acceptance.Claim) string {
	if len(c.Verifiers) != 1 {
		return "combined"
	}
	switch v := c.Verifiers[0].Type; v {
	case verifier.TypeConfig, verifier.TypeHash, verifier.TypeSchema, verifier.TypeModel, verifier.TypeApproval,
		verifier.TypeProvenance, verifier.TypeStatistical, verifier.TypeReplay, verifier.TypeOOB, verifier.TypeStatement, verifier.TypeProducer:
		return v
	default:
		return "other"
	}
}

func blocker(rule string) string {
	switch rule {
	case independentRelease, acceptance.BlockSecurityViolated, acceptance.BlockEvidenceConflicted, acceptance.BlockEvidenceConflictedCritical,
		acceptance.BlockToolSchemaDrift, acceptance.BlockModelIdentityDrift, acceptance.BlockCriticalCoverage,
		acceptance.BlockMissingApproval, acceptance.BlockBaselineRegression, acceptance.BlockUnmetCondition,
		acceptance.BlockRequireVerified, acceptance.BlockNoClaims, acceptance.BlockOpenChallenge, acceptance.BlockEvidenceMissing:
		return rule
	}
	return "other_policy_block"
}

func (c *check) need(kind string) {
	c.Missing = true
	c.Actions = append(c.Actions, kind)
}

func (c *check) inspect(r acceptance.Receipt) {
	switch r.Outcome {
	case acceptance.OutcomeRejectRelease, acceptance.OutcomeEscalate:
		c.Actions = append(c.Actions, "investigate_violation")
	case acceptance.OutcomeInsufficient:
		c.need("collect_evidence")
	case acceptance.OutcomeHoldAdjudication:
		c.Actions = append(c.Actions, "resolve_conflict")
	case acceptance.OutcomeConditionalAccept:
		c.Actions = append(c.Actions, "reproduce_locally")
	}
	if r.Evidence == acceptance.EvidenceMissing || len(r.Missing) > 0 {
		c.need("collect_evidence")
	}
	for _, gap := range r.Gaps {
		switch {
		case gap == "missing_approval":
			c.need("obtain_approval_record")
		case strings.HasPrefix(gap, "missing_pin:"):
			c.need("bind_artifact")
		case strings.HasPrefix(gap, "no_verifier:"):
			c.need("provide_verifier")
		default:
			c.need("collect_evidence")
		}
	}
}

func project(p *acceptance.Profile, g *acceptance.GateReport, mode string) summary {
	coverage := acceptance.ComputeCoverage(p.Claims, p.Receipts)
	s := summary{Schema: Schema, Scope: mode, Final: g.Final.Outcome, Candidate: g.AcceptanceDecision.Outcome,
		Counts: counts{Checks: coverage.Claims, Verified: coverage.Verified, Supported: coverage.Supported, Missing: coverage.Missing,
			Conflicted: coverage.Conflicted, Challenges: len(g.Challenges), Blockers: len(g.Final.Blockers)},
		Reasons: []string{}, Impacted: []check{}, Limitations: []string{"supplied_inputs_only", "no_deployment_authority"}}
	if mode == "local_signed" {
		s.Limitations = append(s.Limitations, "release_grants_not_checked")
	}
	checks := make([]check, len(p.Claims))
	index := map[string]*check{}
	for i, c := range p.Claims {
		checks[i] = check{Number: i + 1, Kind: category(c)}
		index[c.ID] = &checks[i]
	}
	for _, r := range p.Receipts {
		c := index[r.ClaimID]
		c.Evidence, c.Security, c.Outcome = r.Evidence, r.Security, r.Outcome
		c.inspect(r)
	}
	for _, b := range g.Final.Blockers {
		s.Reasons = append(s.Reasons, blocker(b.Rule))
		c := index[b.ClaimID]
		if c == nil {
			s.Counts.ScopeBlockers++
			continue
		}
		c.Blocked = true
		switch b.Rule {
		case acceptance.BlockOpenChallenge:
			c.Actions = append(c.Actions, "review_signed_challenge")
		case acceptance.BlockMissingApproval:
			c.need("obtain_approval_record")
		case acceptance.BlockRequireVerified:
			c.need("verify_locally")
		case acceptance.BlockToolSchemaDrift, acceptance.BlockModelIdentityDrift, acceptance.BlockBaselineRegression:
			c.need("recheck_change")
		}
	}
	for _, d := range g.Drift {
		if c := index[d.ClaimID]; c != nil && d.Kind != acceptance.KindDriftOpenChallenge {
			if d.Reverifie {
				c.Actions = append(c.Actions, "change_reverified")
			} else {
				c.Actions = append(c.Actions, "review_change")
			}
		}
	}
	switch s.Final {
	case acceptance.OutcomeAccept:
		s.Reasons = append(s.Reasons, "policy_met")
	case acceptance.OutcomeInsufficientE:
		s.Reasons = append(s.Reasons, "insufficient_evidence")
	}
	if len(s.Reasons) == 0 {
		s.Reasons = append(s.Reasons, "policy_blocked")
	}
	slices.Sort(s.Reasons)
	s.Reasons = slices.Compact(s.Reasons)
	for _, c := range checks {
		if c.Missing {
			s.Counts.NeedsEvidence++
		}
		if c.Blocked && len(c.Actions) == 0 {
			c.Actions = []string{"review_policy"}
		}
		if len(c.Actions) == 0 {
			continue
		}
		slices.Sort(c.Actions)
		c.Actions = slices.Compact(c.Actions)
		s.Impacted = append(s.Impacted, c)
	}
	// Always keep blockers ahead of non-blocking follow-ups at the cap.
	slices.SortStableFunc(s.Impacted, func(a, b check) int {
		if a.Blocked != b.Blocked {
			if a.Blocked {
				return -1
			}
			return 1
		}
		if a.Missing != b.Missing {
			if a.Missing {
				return -1
			}
			return 1
		}
		return a.Number - b.Number
	})
	s.Counts.Impacted = len(s.Impacted)
	if len(s.Impacted) > VisibleChecks {
		s.Counts.Omitted = len(s.Impacted) - VisibleChecks
		s.Impacted = s.Impacted[:VisibleChecks]
		s.Limitations = append(s.Limitations, "check_list_truncated")
	}
	return s
}

func (s summary) encode() (Output, error) {
	raw, err := json.Marshal(s)
	if err != nil || len(raw)+1 > MaxJSONBytes {
		return Output{}, errors.New("machine summary exceeds limit")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "## CatchClaw · Final gate **%s**\n\n", s.Final.Label())
	fmt.Fprintf(&b, "Candidate **%s** · Review scope `%s`\n\n", s.Candidate.Label(), s.Scope)
	fmt.Fprintf(&b, "Gate reasons · `%s`\n\n", strings.Join(s.Reasons, "`, `"))
	c := s.Counts
	b.WriteString("| Checks | Verified | Supported | Missing | Conflicted | Need evidence | Impacted |\n| ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d | %d |\n\n", c.Checks, c.Verified, c.Supported, c.Missing, c.Conflicted, c.NeedsEvidence, c.Impacted)
	fmt.Fprintf(&b, "Signed challenges %d · Gate blockers %d · Blockers outside individual checks %d\n\n", c.Challenges, c.Blockers, c.ScopeBlockers)
	if len(s.Reviews) > 0 {
		b.WriteString("| Supplied challenge | Status | Reason |\n| ---: | --- | --- |\n")
		for _, review := range s.Reviews {
			fmt.Fprintf(&b, "| %d | %s | %s |\n", review.Number, review.Status, review.Reason)
		}
		b.WriteString("\nA checked correction cannot authorize release or close a business case.\n\n")
	}
	if len(s.Impacted) > 0 {
		b.WriteString("Numbers follow the signed candidate's check order.\n\n")
		b.WriteString("| Check | Type | Evidence | Security | Blocks gate | Follow-up |\n| ---: | --- | --- | --- | --- | --- |\n")
		for _, item := range s.Impacted {
			fmt.Fprintf(&b, "| %d | %s | %s | %s | %t | %s |\n", item.Number, item.Kind, item.Evidence, item.Security, item.Blocked,
				strings.ReplaceAll(strings.Join(item.Actions, ", "), "_", " "))
		}
		b.WriteByte('\n')
	}
	if c.Omitted != 0 {
		fmt.Fprintf(&b, "Impacted checks omitted from the table · %d. Counts include every check.\n\n", c.Omitted)
	}
	if s.Scope == "local_signed" {
		b.WriteString("Release grants and baseline were outside this signed local review. ")
	}
	b.WriteString("Only supplied inputs were checked. This summary grants no deployment authority.\n")
	if b.Len() > MaxMarkdownBytes {
		return Output{}, errors.New("rendered summary exceeds limit")
	}
	return Output{JSON: append(raw, '\n'), Markdown: []byte(b.String()), Accepted: s.Final == acceptance.OutcomeAccept}, nil
}
