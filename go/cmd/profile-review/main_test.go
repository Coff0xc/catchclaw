package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/presentation"
)

const fixed = "../../internal/enterprise/profilereview/testdata/legacy/"

func fixturePath(t *testing.T, path string) string {
	t.Helper()
	name, err := filepath.EvalSymlinks(filepath.Join(fixed, path))
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func invoke(t *testing.T, want int, args ...string) response {
	t.Helper()
	var out bytes.Buffer
	code := run(args, &out, time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC))
	if code != want || out.Len() > 256<<10 {
		t.Fatalf("unexpected exit %d, output length %d", code, out.Len())
	}
	for _, forbidden := range []string{"not-for-logs", "Example AI Service", "ed25519:", "model.refusal-rate-under-bound", "BEGIN PUBLIC KEY"} {
		if bytes.Contains(out.Bytes(), []byte(forbidden)) {
			t.Fatal("leaked original data or arguments")
		}
	}
	var r response
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Display == "" {
		t.Fatal(err, out.String())
	}
	return r
}

func TestLegacySignatureAndLanguages(t *testing.T) {
	path := fixturePath(t, "archive/profile.json")
	key := fixturePath(t, "operator/trust.pem")
	trust, err := attestation.LoadPublic(key)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Baseline 85f9fe3 produced this record using its own accept run
	// and accept sign. Changing the fixture and its local policy together
	// must not silently replace this cross-version contract.
	if evidence.HashBytes(initial) != "sha256:0755b4bff81e1ff86c6d4f11c0a5aee7846fd783f8b16cb8d1588ec7d0607d63" ||
		trust.KeyID != "ed25519:54c581e063d2ba95" {
		t.Fatal("historical profile bytes or signer changed")
	}
	args := []string{"check", "--dir", fixturePath(t, "archive"), "--trust", key,
		"--policy", fixturePath(t, "operator/policy.json"), "--plan", fixturePath(t, "operator/plan.json")}
	var first profilereview.Result
	display := map[string]bool{}
	for _, lang := range []string{"en", "zh", "pseudo"} {
		got := invoke(t, 0, append(args, "--lang", lang)...)
		if got.Review.State != profilereview.Reproduced || !got.Review.ComparedSnapshot || len(got.Review.Claims) != 1 {
			t.Fatal(got)
		}
		if got.Review.Claims[0].Fingerprint != "sha256:97a5239c5a27ebe0d486812aacb3f77338b4b9a54cbd88321ba1b6d06f6dbeff" ||
			got.Review.FactsDigest != "sha256:6929253b8401d7bb4dbd0d74d8e141dc507bb60dfd29c2b3213e6172345036d4" {
			t.Fatal("historical claim or structured decision facts changed")
		}
		if display[got.Display] {
			t.Fatal("language was not applied")
		}
		display[got.Display] = true
		if lang == "en" {
			first = got.Review
		} else if !reflect.DeepEqual(first, got.Review) {
			t.Fatal("translation changed machine facts or fingerprints")
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(after, initial) {
			t.Fatal("signed bytes changed")
		}
		profile, err := acceptance.LoadProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := profile.BodyForSignature()
		if err != nil || evidence.HashBytes(body) != profile.Signature.Digest ||
			profile.Signature.Digest != "sha256:c98a235d61b055cb4b8bc00a9763191a6312397045a7366d0e09d3a835656bf6" {
			t.Fatal("different signed body")
		}
		valid, err := attestation.VerifyProfile(profile, *trust)
		if err != nil || !valid.Valid || !valid.Trusted || valid.SelfSigned {
			t.Fatal("signature no longer valid")
		}
		facts, err := evidence.HashValue(presentation.FromDecision(*profile, profile.Decision))
		if err != nil || facts != got.Review.FactsDigest {
			t.Fatal("presentation changed decision facts")
		}
	}
	partial := invoke(t, 2, args[:len(args)-2]...)
	if partial.Review.State != profilereview.SignatureOnly || len(partial.Review.Claims) != 0 || partial.Review.ProfileID != "" {
		t.Fatal(partial)
	}
}

func TestCommandPackIsExclusiveAndDiagnosticsAreBounded(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "packet")
	args := []string{"pack", "--profile", fixturePath(t, "archive/profile.json"), "--bundle", fixturePath(t, "archive/evidence.json"), "--out", out}
	if got := invoke(t, 0, args...); got.Review.State != profilereview.Packed {
		t.Fatal(got)
	}
	invoke(t, 1, args...)
	invoke(t, 1, "check", "--trust", "not-for-logs", "--trust", "not-for-logs")
	invoke(t, 1, "check", "--dir", "not-for-logs", "--policy", "not-for-logs")
	invoke(t, 1, "check", "--lang", "not-for-logs")
	invoke(t, 1, "pack", "--unknown", "not-for-logs")
	var help bytes.Buffer
	if run([]string{"--help"}, &help, time.Time{}) != 0 || !bytes.Contains(help.Bytes(), []byte("--semantics")) {
		t.Fatal("missing usage")
	}
}
