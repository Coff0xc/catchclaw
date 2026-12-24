package provenance

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
)

func signTest(t *testing.T, p *Proof, k *attestation.Key) {
	t.Helper()
	if err := attestation.Sign(p, k); err != nil {
		t.Fatal(err)
	}
	p.Signature.SignedAt = p.IssuedAt.Format(time.RFC3339Nano)
	p.Signature.PublicKey = ""
	p.Signature.Description = ""
}

func TestSelfAssertedProofNeverInstallsTrust(t *testing.T) {
	var in Input
	if err := json.Unmarshal(Sample(), &in); err != nil {
		t.Fatal(err)
	}
	// Use another real, transient test key with the very same principal.
	// Neither a display label nor an embedded key can replace the root.
	key, err := attestation.Generate("synthetic-build-office")
	if err != nil {
		t.Fatal(err)
	}
	signTest(t, in.Proof, key)
	r := newReview(&in)
	if err := r.load(); err != nil {
		t.Fatal(err)
	}
	if r.proofStatus() != "untrusted" {
		t.Fatal("unregistered key accepted")
	}
	in.Proof.Signature.PublicKey = "embedded-key"
	if in.Proof.wellFormed() {
		t.Fatal("input could supply its own trust root")
	}
}
