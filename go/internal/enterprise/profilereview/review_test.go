package profilereview

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

const legacy = "testdata/legacy/"

func checkErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	checkErr(t, err)
	return data
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	checkErr(t, os.WriteFile(path, data, 0600))
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	checkErr(t, err)
	return raw
}

func fixture(t *testing.T) Request {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	checkErr(t, err)
	dir := filepath.Join(base, "archive")
	checkErr(t, os.Mkdir(dir, 0700))
	for _, name := range []string{manifestName, profileName, bundleName, semanticName} {
		write(t, filepath.Join(dir, name), read(t, legacy+"archive/"+name))
	}
	for _, name := range []string{"plan.json", "policy.json", "trust.pem"} {
		write(t, filepath.Join(base, name), read(t, legacy+"operator/"+name))
	}
	return Request{Dir: dir, Plan: filepath.Join(base, "plan.json"), Policy: filepath.Join(base, "policy.json"),
		Trust: filepath.Join(base, "trust.pem"), Now: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)}
}

func policyFor(t *testing.T, r Request) Policy {
	t.Helper()
	var p Policy
	checkErr(t, json.Unmarshal(read(t, r.Policy), &p))
	return p
}

func checkState(t *testing.T, r Request, state, reason string) Result {
	t.Helper()
	out := Check(t.Context(), r)
	if out.State != state || out.Reason != reason {
		t.Fatalf("expected %s/%s, got %+v", state, reason, out)
	}
	if (state == Rejected || state == SignatureOnly) && (len(out.Claims) != 0 || out.FactsDigest != "" || len(out.Differences) != 0 || out.ProfileID != "") {
		t.Fatal("partial or denied review disclosed details", out)
	}
	return out
}

func TestHistoricalProfileAndMissingMaterials(t *testing.T) {
	r := fixture(t)
	result := checkState(t, r, Reproduced, "consistent")
	if !result.ComparedSnapshot || len(result.Claims) != 1 || len(result.Claims[0].Differences) != 0 || !evidence.IsHash(result.FactsDigest) {
		t.Fatal(result)
	}
	dir := filepath.Join(filepath.Dir(r.Dir), "new")
	in := PackRequest{Profile: filepath.Join(r.Dir, profileName), Bundle: filepath.Join(r.Dir, bundleName),
		Semantics: filepath.Join(r.Dir, semanticName), Out: dir}
	result = Pack(in)
	if result.State != Packed || result.ManifestDigest != policyFor(t, r).ManifestDigest {
		t.Fatal(result)
	}
	if Pack(in).State != Rejected {
		t.Fatal("overwrote an existing packet")
	}
	for _, name := range []string{manifestName, profileName, bundleName, semanticName} {
		if !bytes.Equal(read(t, filepath.Join(dir, name)), read(t, filepath.Join(r.Dir, name))) {
			t.Fatal("changed original bytes", name)
		}
	}
	for name, reason := range map[string]string{manifestName: "manifest_unavailable", bundleName: "evidence_unavailable", semanticName: "snapshot_unavailable"} {
		t.Run(name, func(t *testing.T) {
			q := fixture(t)
			checkErr(t, os.Remove(filepath.Join(q.Dir, name)))
			checkState(t, q, SignatureOnly, reason)
		})
	}
	checkErr(t, os.Remove(r.Plan))
	checkState(t, r, SignatureOnly, "plan_unavailable")
	checkErr(t, os.Remove(filepath.Join(r.Dir, profileName)))
	checkState(t, r, Rejected, "profile_unavailable")
}

func TestReviewGrantAndSignerBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, state, why string
		edit             func(*Policy, time.Time)
	}{
		{"other-key", Rejected, "wrong_key", func(p *Policy, _ time.Time) { p.KeyID = "other" }},
		{"wrong-principal", Rejected, "wrong_key", func(p *Policy, _ time.Time) { p.Principal = "wrong" }},
		{"other-product", Rejected, "wrong_scope", func(p *Policy, _ time.Time) { p.ProductID = "other" }},
		{"another-plan", Rejected, "wrong_scope", func(p *Policy, _ time.Time) { p.PlanID = evidence.HashBytes([]byte("other")) }},
		{"expired", Rejected, "expired", func(p *Policy, at time.Time) { p.ValidUntil = at }},
		{"not-yet-valid", Rejected, "not_yet_valid", func(p *Policy, at time.Time) { p.ValidFrom = at.Add(time.Second) }},
		{"revoked", Rejected, "revoked", func(p *Policy, at time.Time) { p.RevokedAt = at }},
		{"version", SignatureOnly, "version_unsupported", func(p *Policy, _ time.Time) { p.PublisherVersion = "1.0.0" }},
		{"reader", SignatureOnly, "version_unsupported", func(p *Policy, _ time.Time) { p.ReviewerVersion = "0.1" }},
		{"extra-map", Rejected, "map_mismatch", func(p *Policy, _ time.Time) { p.PromptfooMapDigest = evidence.HashBytes(nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fixture(t)
			p := policyFor(t, r)
			tc.edit(&p, r.Now)
			write(t, r.Policy, encode(t, p))
			checkState(t, r, tc.state, tc.why)
		})
	}
	r := fixture(t)
	other, err := attestation.Generate("other")
	checkErr(t, err)
	p := policyFor(t, r)
	p.Principal = "other"
	p.KeyID = other.KeyID
	write(t, r.Policy, encode(t, p))
	write(t, r.Trust, attestation.PublicPEM(other.Public, other.KeyID, "other"))
	checkState(t, r, Rejected, "wrong_key")
}

func TestReviewRejectsAmbiguousOrTamperedInput(t *testing.T) {
	for name, why := range map[string]string{manifestName: "invalid_manifest", bundleName: "evidence_mismatch", semanticName: "snapshot_mismatch", profileName: "invalid_profile"} {
		t.Run(name, func(t *testing.T) {
			r := fixture(t)
			path := filepath.Join(r.Dir, name)
			// Even whitespace changes the independently pinned original bytes.
			write(t, path, append(read(t, path), ' '))
			checkState(t, r, Rejected, why)
		})
	}
	r := fixture(t)
	write(t, filepath.Join(r.Dir, "hidden.txt"), []byte("private"))
	checkState(t, r, Rejected, "directory_invalid")
	r = fixture(t)
	write(t, r.Plan, []byte(`{"schema":"one","schema":"two"}`))
	checkState(t, r, Rejected, "plan_mismatch")
	r = fixture(t)
	write(t, r.Trust, bytes.Repeat(read(t, r.Trust), 2))
	checkState(t, r, Rejected, "wrong_key")
	r = fixture(t)
	write(t, r.Policy, append(read(t, r.Policy), []byte("{}")...))
	checkState(t, r, Rejected, "policy_invalid")
	r = fixture(t)
	r.Policy = filepath.Join(r.Dir, manifestName)
	checkState(t, r, Rejected, "policy_invalid")
}

func TestIndirectDirectoryLinks(t *testing.T) {
	r := fixture(t)
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(filepath.Dir(r.Dir), alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	q := r
	q.Dir = filepath.Join(alias, "archive")
	checkState(t, q, Rejected, "directory_invalid")
	q = r
	q.Plan = filepath.Join(alias, "plan.json")
	checkState(t, q, Rejected, "plan_mismatch")
	memberPath := filepath.Join(r.Dir, bundleName)
	target := filepath.Join(filepath.Dir(r.Dir), "target.json")
	checkErr(t, os.Rename(memberPath, target))
	checkErr(t, os.Symlink(target, memberPath))
	checkState(t, r, Rejected, "directory_invalid")
}

// Model a signed producer using a different implementation of one
// verifier. All signatures and bundle references remain valid.
type divergent struct{ original acceptance.Verifier }

func (d divergent) Type() string { return verifier.TypeStatistical }
func (d divergent) Verify(ctx context.Context, req acceptance.Request) (acceptance.Verdict, error) {
	if req.Claim.ID == "z.changed" && len(req.Items()) == 1 {
		return acceptance.Verdict{Evidence: acceptance.EvidenceSupported, Security: acceptance.SecurityViolated, EvidenceIDs: []string{req.Items()[0].ID}}, nil
	}
	return d.original.Verify(ctx, req)
}

func TestSignedClaimDifferenceIsLocalized(t *testing.T) {
	r := fixture(t)
	original, err := acceptance.LoadPlan(r.Plan)
	checkErr(t, err)
	claims := original.Policy.Claims
	more := claims[0]
	more.ID = "z.changed"
	original.Policy.Claims = append(claims, more)
	plan, err := acceptance.Compile(original.Subject, original.Policy)
	checkErr(t, err)
	bundle, err := evidence.LoadBundle(filepath.Join(r.Dir, bundleName))
	checkErr(t, err)
	// The original evidence is scoped to claim 1. Give claim 2 an
	// independent, explicitly addressed synthetic observation as well.
	additional := bundle.Items[0]
	additional.Claims = []string{more.ID}
	if n, err := bundle.Add(additional); err != nil || n != 1 {
		t.Fatal("could not add second observation", n, err)
	}
	base, err := verifier.NewRegistry().Build(plan.Claims[0].Verifiers[0])
	checkErr(t, err)
	registry := acceptance.NewRegistry()
	registry.RegisterVerifier(divergent{base})
	r = signedFixture(t, r, plan, bundle, registry)
	review := checkState(t, r, Different, "differences_found")
	if len(review.Claims) != 2 || len(review.Claims[0].Differences) != 0 ||
		!slices.Contains(review.Claims[1].Differences, "semantic_fingerprint") || !slices.Contains(review.Claims[1].Differences, "security") {
		t.Fatalf("misattributed differences: %+v", review)
	}
	if !reflect.DeepEqual(review, Check(t.Context(), r)) {
		t.Fatal("replay changed on repeated read")
	}
}

func signedFixture(t *testing.T, r Request, plan *acceptance.Plan, bundle *evidence.Bundle, registry *acceptance.Registry) Request {
	t.Helper()
	p := policyFor(t, r)
	write(t, r.Plan, encode(t, plan))
	checkErr(t, bundle.Save(filepath.Join(r.Dir, bundleName)))
	legacyProfile, err := acceptance.LoadProfile(filepath.Join(r.Dir, profileName))
	checkErr(t, err)
	profile, snapshot, err := acceptance.BuildProfileWithSemantics(t.Context(), plan, bundle, registry, acceptance.Options{Now: r.Now}, legacyProfile.Tool)
	checkErr(t, err)
	key, err := attestation.Generate("synthetic-difference")
	checkErr(t, err)
	checkErr(t, attestation.Sign(profile, key))
	write(t, r.Trust, attestation.PublicPEM(key.Public, key.KeyID, "synthetic-difference"))
	write(t, filepath.Join(r.Dir, profileName), encode(t, profile))
	write(t, filepath.Join(r.Dir, semanticName), encode(t, snapshot))
	out := filepath.Join(filepath.Dir(r.Dir), "alternate")
	packed := Pack(PackRequest{Profile: filepath.Join(r.Dir, profileName), Bundle: filepath.Join(r.Dir, bundleName),
		Semantics: filepath.Join(r.Dir, semanticName), Out: out})
	if packed.State != Packed {
		t.Fatal(packed)
	}
	p.ManifestDigest, p.KeyID, p.Principal, p.PlanID, p.ProfileID = packed.ManifestDigest, key.KeyID, "synthetic-difference", plan.PlanID, profile.ProfileID
	p.ProductID, p.SubjectName = plan.Subject.ProductID, plan.Subject.Name
	write(t, r.Policy, encode(t, p))
	r.Dir = out
	return r
}

func TestIndependentAssertionMapping(t *testing.T) {
	root := "../../../pkg/catchclaw/acceptance/testdata/promptfoo/"
	plan, err := acceptance.LoadPlan(root + "plan.json")
	checkErr(t, err)
	m, err := acceptance.LoadPromptfooMap(root+"map.json", plan)
	checkErr(t, err)
	b, _, err := acceptance.LoadEvidencePaths([]string{root + "report.json"}, acceptance.EvidenceOptions{Promptfoo: m})
	checkErr(t, err)
	pin, err := evidence.HashJSON(read(t, root+"map.json"))
	checkErr(t, err)
	b.Subject = plan.Subject.Name + " " + plan.Subject.Version
	r := signedFixture(t, fixture(t), plan, b, verifier.NewRegistry())
	checkState(t, r, SignatureOnly, "map_unavailable")
	p := policyFor(t, r)
	p.PromptfooMapDigest = evidence.HashBytes(nil)
	write(t, r.Policy, encode(t, p))
	checkState(t, r, Rejected, "map_mismatch")
	p.PromptfooMapDigest = pin
	write(t, r.Policy, encode(t, p))
	got := checkState(t, r, Reproduced, "consistent")
	signed, err := acceptance.LoadProfile(filepath.Join(r.Dir, profileName))
	checkErr(t, err)
	if len(got.Claims) != 4 || signed.Decision.Outcome != "reject" {
		t.Fatal("reproducing a rejection did not retain all four assertions")
	}
	b.Items = b.Items[1:]
	if mappingStatus(b, pin) != "map_mismatch" {
		t.Fatal("missing mapping manifest")
	}
}
