package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/reviewsummary"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/challenge"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

const (
	oldPayload   = `{"access":{"mode":"token"},"label":"original"}`
	fixedPayload = `{"access":{"mode":"mutual_tls"},"label":"original"}`
)

type disputeFixture struct {
	req                                     reviewsummary.Request
	publisher, baseline, objector, reviewer *attestation.Key
}

func disputeSample(t *testing.T, at time.Time) *disputeFixture {
	t.Helper()
	newKey := func(name string) *attestation.Key {
		k, err := attestation.Generate(private + "-" + name)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	f := &disputeFixture{publisher: newKey("publisher"), baseline: newKey("baseline"), objector: newKey("objector"), reviewer: newKey("reviewer")}
	sub := acceptance.Subject{ProductID: "synthetic", Name: private, Version: "v1", Components: []acceptance.Component{{BOMRef: "api", Name: "api"}}}
	claim := acceptance.Claim{ID: "gateway.approved", Statement: "Gateway blocks anonymous access", Components: []string{"api"}, Control: "access",
		Verifiers: []acceptance.VerifierSpec{{Type: verifier.TypeConfig, Params: map[string]string{"path": "access.mode", "not_equals": "anonymous"}}}}
	plan, err := acceptance.Compile(sub, acceptance.Policy{Name: "test", Claims: []acceptance.Claim{claim}})
	if err != nil {
		t.Fatal(err)
	}
	in := &f.req.Inputs
	in.Plan = plan
	in.At = at
	in.Trusted = []attestation.Trust{f.publisher.AsTrust(), f.baseline.AsTrust(), f.objector.AsTrust()}
	f.req.CorrectionTrust = []attestation.Trust{f.reviewer.AsTrust()}
	f.req.BaselineBundle = f.bundle(t, oldPayload, at.Add(-5*time.Hour))
	in.Baseline = f.profile(t, f.req.BaselineBundle, f.baseline, at.Add(-4*time.Hour))
	in.Bundle = f.bundle(t, fixedPayload, at.Add(-2*time.Hour))
	f.rebuild(t)
	grant := func(k *attestation.Key, r attestation.ReleaseRole) attestation.ReleaseGrant {
		return attestation.ReleaseGrant{KeyID: k.KeyID, Principal: k.Principal, Role: r, NotBefore: at.Add(-6 * time.Hour), ExpiresAt: at.Add(2 * time.Hour)}
	}
	f.req.Authorization = &attestation.ReleaseAuthorization{Schema: "catchclaw.release-authorization/v1", ProductID: sub.ProductID,
		SubjectName: sub.Name, PlanID: plan.PlanID, PolicyDigest: in.Baseline.PolicyDigest, BaselineProfileID: in.Baseline.ProfileID,
		Grants: []attestation.ReleaseGrant{grant(f.publisher, attestation.RoleCandidatePublisher), grant(f.baseline, attestation.RoleBaselinePublisher),
			grant(f.objector, attestation.RoleChallengeReviewer), grant(f.reviewer, attestation.RoleChallengeReviewer)}}
	d := acceptance.Challenge{Schema: acceptance.ChallengeSchema, ProfileID: in.Baseline.ProfileID, ClaimID: claim.ID,
		ReceiptHash: in.Baseline.Receipts[0].ReceiptHash, Verdict: acceptance.ChallengeDisagrees, CreatedAt: at.Add(-3 * time.Hour).Format(time.RFC3339),
		Actor: f.objector.Principal, Summary: private + " transcript token=placeholder"}
	if err := attestation.Sign(&d, f.objector); err != nil {
		t.Fatal(err)
	}
	in.Challenges = []acceptance.Challenge{d}
	return f
}

func (f *disputeFixture) bundle(t *testing.T, payload string, at time.Time) *evidence.Bundle {
	t.Helper()
	b := evidence.NewBundle(private + " v1")
	b.CreatedAt = at.Format(time.RFC3339)
	item := evidence.NewItem(evidence.KindConfigSnapshot, "fixed-source", evidence.OutcomeInconclusive, private)
	item.Lineage.Trust = evidence.TrustLocal
	item.Target = "staging"
	item.Controls = []string{"access"}
	item.Component = "api"
	item.CapturedAt = b.CreatedAt
	item.WithPayload(json.RawMessage(payload))
	if _, err := b.Add(item); err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *disputeFixture) profile(t *testing.T, b *evidence.Bundle, k *attestation.Key, at time.Time) *acceptance.Profile {
	t.Helper()
	p, err := acceptance.BuildProfile(t.Context(), f.req.Inputs.Plan, b, verifier.NewRegistry(), acceptance.Options{Now: at}, acceptance.Tool{Name: private})
	if err != nil {
		t.Fatal(err)
	}
	if err := attestation.Sign(p, k); err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *disputeFixture) rebuild(t *testing.T) {
	t.Helper()
	if err := f.req.Inputs.Bundle.Seal(); err != nil {
		t.Fatal(err)
	}
	f.req.Inputs.Candidate = f.profile(t, f.req.Inputs.Bundle, f.publisher, f.req.Inputs.At.Add(-time.Hour))
}

func (f *disputeFixture) sign(t *testing.T) challenge.Review {
	t.Helper()
	draft, err := reviewsummary.PrepareCorrection(f.req)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := reviewsummary.SignCorrection(f.req, draft, f.reviewer)
	if err != nil {
		t.Fatal(err)
	}
	return *signed
}

type correctionResult struct {
	Final   string                   `json:"final"`
	Reasons []string                 `json:"reasons"`
	Counts  struct{ Challenges int } `json:"counts"`
	Reviews []struct {
		Number         int
		Status, Reason string
	} `json:"challenge_reviews"`
}

func correctionCheck(t *testing.T, raw []byte, reason string) correctionResult {
	t.Helper()
	var s correctionResult
	if json.Unmarshal(raw, &s) != nil || s.Final != "hold" || len(s.Reviews) == 0 || s.Reviews[0].Reason != reason ||
		bytes.Contains(raw, []byte(private)) || bytes.Contains(raw, []byte("mutual_tls")) {
		t.Fatalf("want %s, got %s", reason, raw)
	}
	if reason == "independent_correction_verified" {
		if s.Reviews[0].Status != "resolved" || !slices.Contains(s.Reasons, "independent_release_review_required") {
			t.Fatal("release protection missing")
		}
	} else if s.Reviews[0].Status != "pending" || !slices.Contains(s.Reasons, acceptance.BlockOpenChallenge) {
		t.Fatal("missing challenge blocker")
	}
	return s
}

type correctionFiles struct {
	base, withEvidence, prepare, confirm, verify []string
	draft, signed, key, pub, challenge           string
}

func (f *disputeFixture) cli(t *testing.T) correctionFiles {
	t.Helper()
	in := f.req.Inputs
	root := t.TempDir()
	path := func(name string) string { return filepath.Join(root, private+name) }
	write := func(name string, v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path(name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path(name)
	}
	pub := func(name string, k *attestation.Key) string {
		if err := k.SavePublic(path(name)); err != nil {
			t.Fatal(err)
		}
		return path(name)
	}
	files := correctionFiles{draft: path("draft.json"), signed: path("signed.json"), key: path("review-key.pem"), pub: pub("review-public.pem", f.reviewer), challenge: write("dispute.json", in.Challenges[0])}
	if err := f.reviewer.SavePrivate(files.key); err != nil {
		t.Fatal(err)
	}
	files.base = []string{"--strict", "--profile", write("candidate.json", in.Candidate), "--baseline", write("baseline.json", in.Baseline),
		"--authorization", write("authorization.json", f.req.Authorization), "--plan", write("plan.json", in.Plan), "--bundle", write("corrected.json", in.Bundle),
		"--trust", pub("publisher.pem", f.publisher), "--trust", pub("original.pem", f.baseline), "--trust", pub("objector.pem", f.objector),
		"--challenge", files.challenge}
	files.withEvidence = slices.Concat(files.base, []string{"--baseline-bundle", write("original.json", f.req.BaselineBundle)})
	files.prepare = slices.Concat(files.withEvidence, []string{"--prepare-review", files.draft})
	files.confirm = slices.Concat(files.withEvidence, []string{"--correction-trust", files.pub, "--confirm-review", files.draft, "--review-key", files.key, "--review-out", files.signed})
	files.verify = slices.Concat(files.withEvidence, []string{"--correction-trust", files.pub, "--challenge-review", files.signed})
	return files
}

func TestChallengeReviewCLI(t *testing.T) {
	f := disputeSample(t, now)
	files := f.cli(t)
	plain := execute(t, 2, files.base...)
	if !bytes.Contains(plain, []byte(acceptance.BlockOpenChallenge)) || bytes.Contains(plain, []byte("challenge_reviews")) {
		t.Fatal("legacy gate failed to hold")
	}
	correctionCheck(t, execute(t, 2, files.prepare...), "signed_review_required")
	execute(t, 1, files.prepare...)
	checked := execute(t, 2, files.confirm...)
	correctionCheck(t, checked, "independent_correction_verified")
	execute(t, 1, files.confirm...)
	if err := os.Remove(files.key); err != nil {
		t.Fatal(err)
	}
	if got := execute(t, 2, files.verify...); !bytes.Equal(checked, got) {
		t.Fatal("detached offline review did not reproduce")
	}
	correctionCheck(t, execute(t, 2, slices.Concat(files.withEvidence, []string{"--challenge-review", files.signed})...), "review_key_not_pinned")
	correctionCheck(t, execute(t, 2, slices.Concat(files.base, []string{"--challenge-review", files.signed, "--correction-trust", files.pub})...), "original_evidence_required")
	correctionCheck(t, execute(t, 2, slices.Concat(files.verify, []string{"--challenge-review", files.signed})...), "ambiguous_review")
	if got := execute(t, 2, files.base...); !bytes.Equal(plain, got) {
		t.Fatal("legacy gate or signed input changed")
	}
	for _, path := range []string{files.draft, files.signed} {
		raw, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(raw), private) || bytes.Contains(raw, []byte("mutual_tls")) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
			t.Fatal("leaked raw review material")
		}
	}
}

func TestChallengeReviewRequiresExactDraft(t *testing.T) {
	files := disputeSample(t, now).cli(t)
	execute(t, 2, files.prepare...)
	var draft challenge.Correction
	if !document(files.draft, 32<<10, &draft) {
		t.Fatal("missing draft")
	}
	draft.Corrected.ItemID = draft.Original.ItemID
	raw, err := json.Marshal(draft)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files.draft, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	execute(t, 1, files.confirm...)
	if _, err := os.Stat(files.signed); !os.IsNotExist(err) {
		t.Fatal("signed a substituted draft")
	}
	execute(t, 1, slices.Concat(files.withEvidence, []string{"--review-key", files.key})...)
}
