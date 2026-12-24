package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

var now = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

const private = "untrusted-id"

func execute(t *testing.T, want int, args ...string) []byte {
	t.Helper()
	var result, errors bytes.Buffer
	code := run(args, &result, &errors, now)
	if code != want || strings.Contains(errors.String(), private) || strings.Contains(result.String(), private) ||
		want == 1 && result.Len() != 0 || want != 1 && !json.Valid(result.Bytes()) {
		t.Fatalf("exit %d, wanted %d, diagnostic %s", code, want, errors.String())
	}
	return result.Bytes()
}

type files struct {
	candidate, trust, reviewer, objection, output string
	strict                                        []string
}

func prepare(t *testing.T) files {
	t.Helper()
	root := t.TempDir()
	path := func(name string) string { return filepath.Join(root, private+"-"+name) }
	write := func(name string, value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		file := path(name)
		if err = os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	create := func(name string) (*attestation.Key, string) {
		k, err := attestation.Generate(private)
		if err != nil {
			t.Fatal(err)
		}
		pem := path(name)
		if err := k.SavePublic(pem); err != nil {
			t.Fatal(err)
		}
		return k, pem
	}
	build := func(version string, k *attestation.Key, at time.Time) (*acceptance.Plan, *acceptance.Overlay, *acceptance.Profile, *evidence.Bundle) {
		overlay := &acceptance.Overlay{Schema: acceptance.OverlaySchema, Subject: acceptance.OverlaySubject{ProductID: "model", Name: private, Version: version}}
		subject, err := overlay.Apply(nil)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := acceptance.Compile(*subject, acceptance.Policy{Name: "check", Claims: []acceptance.Claim{{
			ID: private, Statement: "Sensitive request transcript " + private, Control: "approval", Critical: true,
			Verifiers: []acceptance.VerifierSpec{{Type: verifier.TypeConfig, Params: map[string]string{"path": "required", "equals": "true"}}},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		bundle := evidence.NewBundle(subject.Name + " " + subject.Version)
		item := evidence.NewItem(evidence.KindConfigSnapshot, private, evidence.OutcomeInconclusive, private)
		item.Lineage.Trust = evidence.TrustLocal
		item.Controls = []string{"approval"}
		item.WithPayload(json.RawMessage(`{"required":true}`))
		if _, err := bundle.Add(item); err != nil {
			t.Fatal(err)
		}
		p, err := acceptance.BuildProfile(t.Context(), plan, bundle, verifier.NewRegistry(), acceptance.Options{Now: at}, acceptance.Tool{Name: private})
		if err != nil {
			t.Fatal(err)
		}
		if p.Decision.Outcome != acceptance.OutcomeAccept {
			t.Fatal(p.Decision.Outcome)
		}
		if err := attestation.Sign(p, k); err != nil {
			t.Fatal(err)
		}
		return plan, overlay, p, bundle
	}
	candidateKey, candidatePEM := create("candidate.pem")
	baselineKey, baselinePEM := create("baseline.pem")
	reviewerKey, reviewerPEM := create("reviewer.pem")
	plan, overlay, candidate, bundle := build("2", candidateKey, now.Add(-time.Hour))
	_, _, baseline, _ := build("1", baselineKey, now.Add(-2*time.Hour))
	grant := func(k *attestation.Key, role attestation.ReleaseRole) attestation.ReleaseGrant {
		return attestation.ReleaseGrant{KeyID: k.KeyID, Principal: private, Role: role, NotBefore: now.Add(-3 * time.Hour), ExpiresAt: now.Add(time.Hour)}
	}
	auth := attestation.ReleaseAuthorization{Schema: "catchclaw.release-authorization/v1", ProductID: plan.Subject.ProductID,
		SubjectName: plan.Subject.Name, PlanID: plan.PlanID, PolicyDigest: baseline.PolicyDigest, BaselineProfileID: baseline.ProfileID,
		Grants: []attestation.ReleaseGrant{grant(candidateKey, attestation.RoleCandidatePublisher),
			grant(baselineKey, attestation.RoleBaselinePublisher), grant(reviewerKey, attestation.RoleChallengeReviewer)}}
	objection := acceptance.Challenge{Schema: acceptance.ChallengeSchema, ProfileID: candidate.ProfileID, ClaimID: candidate.Claims[0].ID,
		ReceiptHash: candidate.Receipts[0].ReceiptHash, Verdict: acceptance.ChallengeRefutes, CreatedAt: now.Format(time.RFC3339),
		Summary: private + " [link](https://example.invalid)", Actor: private}
	if err := attestation.Sign(&objection, reviewerKey); err != nil {
		t.Fatal(err)
	}
	return files{candidate: write("candidate.json", candidate), trust: candidatePEM, reviewer: reviewerPEM, objection: write("objection.json", objection),
		output: path("result.md"), strict: []string{"--strict", "--authorization", write("auth.json", auth), "--trust", baselinePEM,
			"--trust", reviewerPEM, "--baseline", write("base.json", baseline), "--plan", write("plan.json", plan),
			"--bundle", write("bundle.json", bundle), "--overlay", write("overlay.json", overlay)}}
}

func TestStrictAndLocalGate(t *testing.T) {
	f := prepare(t)
	base := []string{"--trust", f.trust, "--profile", f.candidate}
	accepted := execute(t, 0, base...)
	if !bytes.Contains(accepted, []byte(`"final":"accept"`)) {
		t.Fatal("expected accepted review")
	}
	execute(t, 1, append(base, "--challenge", f.objection)...)
	held := execute(t, 2, append(base, "--challenge", f.objection, "--reviewer-trust", f.reviewer, "--markdown-out", f.output)...)
	if !bytes.Contains(held, []byte(`"final":"hold"`)) || !bytes.Contains(held, []byte(`"candidate":"accept"`)) {
		t.Fatal("signed objection not effective")
	}
	md, err := os.ReadFile(f.output)
	if err != nil || bytes.Contains(md, []byte(private)) || bytes.Contains(md, []byte("example.invalid")) || !bytes.Contains(md, []byte("HOLD")) {
		t.Fatal("unsafe or incorrect markdown")
	}
	strict := append(base, f.strict...)
	accepted = execute(t, 0, strict...)
	if !bytes.Contains(accepted, []byte(`"scope":"strict_inputs"`)) {
		t.Fatal("unexpected fallback")
	}
	execute(t, 2, append(strict, "--challenge", f.objection)...)
	execute(t, 1, append(strict, "--reviewer-trust", f.reviewer)...)
	execute(t, 1, strict[:len(strict)-2]...)
	execute(t, 1, append(base, "--markdown-out", f.output)...)
	after, err := os.ReadFile(f.output)
	if err != nil || !bytes.Equal(md, after) {
		t.Fatal("overwrote previous summary")
	}
	execute(t, 1, append(base, "--markdown-out", f.candidate)...)
	execute(t, 0, base...)
	var stdout, stderr bytes.Buffer
	if got := run(strict, &stdout, &stderr, now.Add(time.Hour)); got != 1 || stdout.Len() != 0 {
		t.Fatal("expired strict authorization accepted")
	}
}

func TestRejectInvalidInputsWithoutDisclosure(t *testing.T) {
	f := prepare(t)
	base := []string{"--trust", f.trust, "--profile", f.candidate}
	for _, args := range [][]string{
		nil, {"--unexpected-" + private}, {"--profile", f.candidate}, {"--trust", f.trust},
		{"--profile", f.candidate, "--trust", f.reviewer}, {"--trust", f.candidate, "--profile", f.candidate},
		append(base, "--baseline", f.candidate), append(base, "--strict"), append(base, "--challenge", f.candidate),
		append(base, "--trust", f.trust), append(base, "--reviewer-trust", f.output), append(base, "--trust", ""),
		append(base, "--markdown-out", "https://example.invalid/"+private), append(base, private),
	} {
		execute(t, 1, args...)
	}
	raw, err := os.ReadFile(f.candidate)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		[]byte(`{"schema":"catchclaw.release-gate/v1","final_decision":{"outcome":"accept"}}`),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"other","schema":`), 1),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"Schema":`), 1),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"token":"untrusted-id","schema":`), 1),
		{0xff}, append(raw, raw...), bytes.Repeat([]byte(" "), maxProfile+1), bytes.Repeat([]byte("["), 65537),
	} {
		if err := os.WriteFile(f.candidate, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		execute(t, 1, base...)
	}
	var out, diag bytes.Buffer
	if run([]string{"--help"}, &out, &diag, now) != 0 || !strings.Contains(out.String(), "--profile") {
		t.Fatal("usage missing")
	}
}
