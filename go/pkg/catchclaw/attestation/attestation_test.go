package attestation

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func sampleChallenge() *acceptance.Challenge {
	return &acceptance.Challenge{
		Schema:    acceptance.ChallengeSchema,
		ProfileID: "sha256:profile",
		ClaimID:   "tool-auth",
		Verdict:   acceptance.ChallengeRefutes,
		Summary:   "independent replay found an unauthenticated path",
		Evidence:  acceptance.EvidenceVerified,
		Security:  acceptance.SecurityViolated,
		Actor:     "reviewer",
		CreatedAt: "2026-01-01T00:00:00Z",
	}
}

func TestSignAndVerifyTrustedAndSelfSigned(t *testing.T) {
	key, err := Generate("release-bot")
	if err != nil {
		t.Fatal(err)
	}
	challenge := sampleChallenge()
	if err := Sign(challenge, key); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := acceptance.VerifyEmbeddedSignature(challenge); err != nil {
		t.Fatalf("acceptance signature check: %v", err)
	}

	selfSigned, err := Verify(challenge)
	if err != nil {
		t.Fatal(err)
	}
	if !selfSigned.Valid || !selfSigned.SelfSigned || selfSigned.Trusted {
		t.Fatalf("embedded-key verification = %+v", selfSigned)
	}

	trusted, err := Verify(challenge, key.AsTrust())
	if err != nil {
		t.Fatal(err)
	}
	if !trusted.Valid || !trusted.Trusted || trusted.SelfSigned || trusted.Principal != "release-bot" {
		t.Fatalf("trusted verification = %+v", trusted)
	}

	other, err := Generate("other")
	if err != nil {
		t.Fatal(err)
	}
	wrongTrust, err := Verify(challenge, other.AsTrust())
	if err != nil {
		t.Fatal(err)
	}
	if wrongTrust.Valid || wrongTrust.Trusted {
		t.Fatalf("wrong trust key was accepted: %+v", wrongTrust)
	}
}

func TestVerifyDetectsArtifactMutation(t *testing.T) {
	key, err := Generate("reviewer")
	if err != nil {
		t.Fatal(err)
	}
	challenge := sampleChallenge()
	if err := Sign(challenge, key); err != nil {
		t.Fatal(err)
	}
	challenge.Summary = "rewritten after signing"

	result, err := Verify(challenge, key.AsTrust())
	if err != nil {
		t.Fatal(err)
	}
	if result.Valid || result.Reason != "the artifact body no longer matches the signed digest" {
		t.Fatalf("mutated artifact verification = %+v", result)
	}
}

func TestProfileSignatureCoversGenerationTime(t *testing.T) {
	key, err := Generate("release-bot")
	if err != nil {
		t.Fatal(err)
	}
	profile := &acceptance.Profile{
		Schema:      acceptance.ProfileSchema,
		GeneratedAt: "2026-01-01T00:00:00Z",
		Claims:      []acceptance.Claim{},
		Receipts:    []acceptance.Receipt{},
	}
	body := *profile
	body.ProfileID = ""
	body.GeneratedAt = ""
	body.Signature = nil
	profile.ProfileID, err = evidence.HashValue(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := Sign(profile, key); err != nil {
		t.Fatal(err)
	}
	profile.GeneratedAt = "2025-01-01T00:00:00Z"
	result, err := Verify(profile, key.AsTrust())
	if err != nil {
		t.Fatal(err)
	}
	if result.Valid {
		t.Fatal("changed profile generation time passed signature verification")
	}
}

func TestKeyPEMRoundTripAndDeclaredIDValidation(t *testing.T) {
	key, err := Generate("builder")
	if err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(t.TempDir(), "signing.pem")
	publicPath := filepath.Join(t.TempDir(), "trusted.pem")
	if err := key.SavePrivate(privatePath); err != nil {
		t.Fatal(err)
	}
	if err := key.SavePublic(publicPath); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPrivate(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := LoadPublic(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.KeyID != key.KeyID || trust.KeyID != key.KeyID {
		t.Fatalf("key ids changed on round trip: generated=%s private=%s public=%s", key.KeyID, loaded.KeyID, trust.KeyID)
	}
	challenge := sampleChallenge()
	if err := Sign(challenge, loaded); err != nil {
		t.Fatal(err)
	}
	result, err := Verify(challenge, *trust)
	if err != nil || !result.Valid || !result.Trusted {
		t.Fatalf("round-tripped key verification = %+v, err=%v", result, err)
	}

	contents, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	mutated := []byte("not a PEM key")
	if err := os.WriteFile(privatePath, mutated, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivate(privatePath); err == nil {
		t.Fatal("malformed private key unexpectedly loaded")
	}
	if err := os.WriteFile(privatePath, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}
