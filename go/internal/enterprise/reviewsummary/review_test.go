package reviewsummary

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/challenge"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

const sensitive = "private-user@example.invalid ./secret/profile.json [click](https://example.invalid) | token-redacted-test\n::warning::untrusted\n<script>unsafe</script>"

func key(t *testing.T) *attestation.Key {
	t.Helper()
	k, err := attestation.Generate(sensitive)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var clock = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func profile(t *testing.T, plan *acceptance.Plan, bundle *evidence.Bundle, k *attestation.Key, at time.Time) *acceptance.Profile {
	t.Helper()
	p, err := acceptance.BuildProfile(t.Context(), plan, bundle, verifier.NewRegistry(), acceptance.Options{Now: at}, acceptance.Tool{Name: sensitive})
	if err != nil {
		t.Fatal(err)
	}
	if err := attestation.Sign(p, k); err != nil {
		t.Fatal(err)
	}
	return p
}

func localFixture(t *testing.T, name string, dispute bool) Request {
	t.Helper()
	root := filepath.Join("..", "..", "..", "..", "examples", "acceptance")
	inventory, err := acceptance.LoadBOM(filepath.Join(root, "bom.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := acceptance.LoadOverlay(filepath.Join(root, "overlay.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	sub, err := overlay.Apply(inventory)
	if err != nil {
		t.Fatal(err)
	}
	policy := "strict"
	if name == "statistical" {
		policy = "statistical"
	}
	pol, err := acceptance.LoadPolicy(filepath.Join(root, "policy-"+policy+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := acceptance.Compile(*sub, *pol)
	if err != nil {
		t.Fatal(err)
	}
	// Match the CLI import boundary. A file declaring its own local trust
	// is downgraded when supplied as an external report.
	bundle, _, err := acceptance.LoadEvidencePaths([]string{filepath.Join(root, "evidence", name+".bundle.json")}, acceptance.EvidenceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	bundle.Subject = plan.Subject.Name + " " + plan.Subject.Version
	publisher := key(t)
	candidate := profile(t, plan, bundle, publisher, clock.Add(-time.Hour))
	req := Request{Inputs: attestation.ReleaseInputs{Candidate: candidate, Trusted: []attestation.Trust{publisher.AsTrust()}, At: clock}}
	if dispute {
		reviewer := key(t)
		c, err := challenge.Run(t.Context(), candidate, candidate.Claims[0].ID, bundle, challenge.Options{
			Actor: sensitive, FixturePath: sensitive, Expectation: &challenge.Expectation{Evidence: "verified"}, Now: clock,
		})
		if err != nil || c.Verdict != acceptance.ChallengeDisagrees {
			t.Fatalf("expected a real fixture disagreement: %v", err)
		}
		c.Summary = sensitive
		if err := attestation.Sign(c, reviewer); err != nil {
			t.Fatal(err)
		}
		req.ReviewerTrust = []attestation.Trust{reviewer.AsTrust()}
		req.Inputs.Challenges = []acceptance.Challenge{*c}
	}
	return req
}

func checked(t *testing.T, req Request) (summary, Output) {
	t.Helper()
	result, err := Evaluate(req)
	if err != nil {
		t.Fatal(err)
	}
	var s summary
	if err := json.Unmarshal(result.JSON, &s); err != nil {
		t.Fatal(err)
	}
	if s.Schema != Schema || s.Counts.Checks != len(req.Inputs.Candidate.Claims) || result.Accepted != (s.Final == acceptance.OutcomeAccept) ||
		!bytes.Contains(result.Markdown, []byte("Final gate **"+s.Final.Label()+"**")) ||
		!bytes.Contains(result.Markdown, []byte("Candidate **"+s.Candidate.Label()+"**")) ||
		len(result.Markdown) > MaxMarkdownBytes || len(result.JSON) > MaxJSONBytes {
		t.Fatal("gate and summary differ")
	}
	second, err := Evaluate(req)
	if err != nil || !reflect.DeepEqual(result, second) {
		t.Fatal("nondeterministic review")
	}
	risks := []string{"private-user", "secret/", "token-redacted", "::warning::", "untrusted", "<script>", "https://",
		req.Inputs.Candidate.Subject.Name, req.Inputs.Candidate.ProfileID, req.Inputs.Candidate.Signature.KeyID, req.Inputs.Candidate.Signature.Value}
	for _, c := range req.Inputs.Candidate.Claims {
		risks = append(risks, c.ID, c.Title, c.Statement)
	}
	for _, risk := range risks {
		if len(risk) < 5 {
			continue
		}
		if strings.Contains(string(result.JSON), risk) || strings.Contains(string(result.Markdown), risk) {
			t.Fatal("unapproved content in output")
		}
	}
	return s, result
}

func invalid(t *testing.T, req Request) {
	t.Helper()
	out, err := Evaluate(req)
	if err == nil || len(out.JSON) != 0 || len(out.Markdown) != 0 || out.Accepted || strings.Contains(err.Error(), "private-user") {
		t.Fatal("unverified or unsafe result")
	}
}

func TestMatchesActualGate(t *testing.T) {
	cases := []struct {
		name             string
		candidate, final acceptance.Outcome
		dispute          bool
	}{
		{"statistical", "accept", "accept", false}, {"statistical", "accept", "hold", true},
		{"benign", "insufficient_evidence", "insufficient_evidence", false},
		{"contradicted", "hold", "hold", false}, {"vulnerable", "reject", "reject", false},
	}
	for _, tc := range cases {
		t.Run(tc.name+"-"+string(tc.final), func(t *testing.T) {
			req := localFixture(t, tc.name, tc.dispute)
			s, _ := checked(t, req)
			actual, err := acceptance.Gate(req.Inputs.Candidate, nil, req.Inputs.Challenges, clock.Format(time.RFC3339))
			if err != nil || s.Candidate != tc.candidate || s.Final != tc.final || actual.Final.Outcome != s.Final ||
				actual.AcceptanceDecision.Outcome != s.Candidate || s.Scope != "local_signed" || len(s.Impacted) == 0 {
				t.Fatalf("gate projection %+v, error %v", s, err)
			}
			switch tc.name {
			case "statistical":
				if tc.dispute && (!slices.Contains(s.Reasons, acceptance.BlockOpenChallenge) || !s.Impacted[0].Blocked ||
					!slices.Contains(s.Impacted[0].Actions, "review_signed_challenge")) {
					t.Fatal("objection lost")
				}
			case "benign":
				if s.Counts.NeedsEvidence == 0 {
					t.Fatal("verified evidence requirement missing")
				}
			case "contradicted":
				if s.Counts.Conflicted == 0 || !slices.Contains(s.Impacted[0].Actions, "resolve_conflict") {
					t.Fatal("contradiction omitted")
				}
			case "vulnerable":
				if !slices.Contains(s.Reasons, acceptance.BlockSecurityViolated) {
					t.Fatal("violation omitted")
				}
			}
		})
	}
}

func TestRejectUnverifiedOrUnboundReview(t *testing.T) {
	cases := map[string]func(*Request){
		"missing profile":         func(r *Request) { r.Inputs.Candidate = nil },
		"missing trust":           func(r *Request) { r.Inputs.Trusted = nil },
		"unknown publisher":       func(r *Request) { r.Inputs.Trusted = r.ReviewerTrust },
		"wrong key id":            func(r *Request) { r.Inputs.Trusted[0].KeyID = "untrusted" },
		"missing reviewer":        func(r *Request) { r.ReviewerTrust = nil },
		"unknown reviewer":        func(r *Request) { r.ReviewerTrust = r.Inputs.Trusted },
		"unsigned":                func(r *Request) { r.Inputs.Candidate.Signature = nil },
		"changed decision":        func(r *Request) { r.Inputs.Candidate.Decision.Outcome = acceptance.OutcomeReject },
		"mutated receipt":         func(r *Request) { r.Inputs.Candidate.Receipts[0].Explain = []string{sensitive} },
		"objection altered":       func(r *Request) { r.Inputs.Challenges[0].Verdict = acceptance.ChallengeConfirms },
		"too many challenges":     func(r *Request) { r.Inputs.Challenges = make([]acceptance.Challenge, MaxChallenges+1) },
		"too many keys":           func(r *Request) { r.Inputs.Trusted = make([]attestation.Trust, MaxKeys+1) },
		"future candidate":        func(r *Request) { r.Inputs.At = clock.Add(-time.Hour - time.Second) },
		"future challenge":        func(r *Request) { r.Inputs.At = clock.Add(-time.Second) },
		"no cutoff":               func(r *Request) { r.Inputs.At = time.Time{} },
		"partial strict":          func(r *Request) { r.Inputs.Plan = &acceptance.Plan{} },
		"missing strict material": func(r *Request) { r.Authorization = &attestation.ReleaseAuthorization{} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			req := localFixture(t, "statistical", true)
			change(&req)
			invalid(t, req)
		})
	}
	for _, change := range []func(*acceptance.Challenge){
		func(c *acceptance.Challenge) { c.ClaimID = "other" },
		func(c *acceptance.Challenge) { c.ProfileID = "other" },
		func(c *acceptance.Challenge) { c.ReceiptHash = "other" },
		func(c *acceptance.Challenge) { c.Verdict = "unsupported" },
	} {
		req := localFixture(t, "statistical", true)
		c := &req.Inputs.Challenges[0]
		change(c)
		reviewer := key(t)
		req.ReviewerTrust = []attestation.Trust{reviewer.AsTrust()}
		if err := attestation.Sign(c, reviewer); err != nil {
			t.Fatal(err)
		}
		invalid(t, req)
	}
}

func TestRejectSignedInconsistentCoverage(t *testing.T) {
	req := localFixture(t, "statistical", false)
	p := req.Inputs.Candidate
	p.Coverage.Supported = 0
	p.Coverage.Verified = 1
	at := p.GeneratedAt
	p.ProfileID, p.GeneratedAt, p.Signature = "", "", nil
	id, err := evidence.HashValue(p)
	if err != nil {
		t.Fatal(err)
	}
	p.ProfileID, p.GeneratedAt = id, at
	publisher := key(t)
	req.Inputs.Trusted = []attestation.Trust{publisher.AsTrust()}
	if err := attestation.Sign(p, publisher); err != nil {
		t.Fatal(err)
	}
	if p.CheckIntegrity() != nil || !trusted(p, req.Inputs.Trusted) {
		t.Fatal("control case must be intact and signed")
	}
	invalid(t, req)
}

func TestClosedVocabulary(t *testing.T) {
	p := &acceptance.Profile{
		Claims: []acceptance.Claim{
			{ID: "first", Verifiers: []acceptance.VerifierSpec{{Type: sensitive}}},
			{ID: "second"},
		},
		Receipts: []acceptance.Receipt{
			{ClaimID: "first", Gaps: []string{"missing_approval", "missing_pin:" + sensitive, "no_verifier:" + sensitive, sensitive}},
			{ClaimID: "second"},
		},
	}
	gate := &acceptance.GateReport{
		Final: acceptance.Decision{Outcome: acceptance.OutcomeHold, Blockers: []acceptance.Blocker{
			{Rule: acceptance.BlockToolSchemaDrift, ClaimID: "first", Detail: sensitive},
			{Rule: acceptance.BlockMissingApproval, ClaimID: "first"},
			{Rule: sensitive},
		}},
		AcceptanceDecision: acceptance.Decision{Outcome: acceptance.OutcomeAccept},
		Drift:              []acceptance.DriftFinding{{ClaimID: "first"}, {ClaimID: "second", Reverifie: true}},
	}
	s := project(p, gate, "strict_inputs")
	got, err := s.encode()
	if err != nil || got.Accepted || s.Counts.ScopeBlockers != 1 || s.Counts.NeedsEvidence != 1 ||
		len(s.Impacted) != 2 || s.Impacted[0].Kind != "other" || s.Impacted[1].Kind != "combined" ||
		!slices.Contains(s.Reasons, "other_policy_block") || !slices.Contains(s.Impacted[1].Actions, "change_reverified") ||
		bytes.Contains(got.JSON, []byte("private-user")) || bytes.Contains(got.Markdown, []byte("private-user")) {
		t.Fatal("raw or missing recommendation")
	}
	want := []string{"bind_artifact", "collect_evidence", "obtain_approval_record", "provide_verifier", "recheck_change", "review_change"}
	if !slices.Equal(s.Impacted[0].Actions, want) {
		t.Fatal("gap actions missing or duplicated")
	}
}

func TestBoundedMissingEvidence(t *testing.T) {
	p := acceptance.Policy{Name: sensitive}
	for i := range VisibleChecks + 17 {
		p.Claims = append(p.Claims, acceptance.Claim{ID: fmt.Sprintf("private-claim-%03d", i), Title: sensitive, Statement: sensitive,
			Critical: i == VisibleChecks+16, Control: sensitive, Verifiers: []acceptance.VerifierSpec{{Type: verifier.TypeConfig}}})
	}
	plan, err := acceptance.Compile(acceptance.Subject{Name: sensitive, Version: "candidate-42"}, p)
	if err != nil {
		t.Fatal(err)
	}
	publisher := key(t)
	candidate := profile(t, plan, evidence.NewBundle("empty"), publisher, clock)
	s, _ := checked(t, Request{Inputs: attestation.ReleaseInputs{Candidate: candidate, At: clock, Trusted: []attestation.Trust{publisher.AsTrust()}}})
	if s.Final != acceptance.OutcomeInsufficientE || s.Counts.Omitted != 17 || len(s.Impacted) != VisibleChecks ||
		s.Counts.Missing != VisibleChecks+17 || s.Counts.NeedsEvidence != VisibleChecks+17 || !s.Impacted[0].Blocked ||
		s.Impacted[0].Number != VisibleChecks+17 || !slices.Contains(s.Limitations, "check_list_truncated") {
		t.Fatalf("bad truncation %+v", s.Counts)
	}
}
