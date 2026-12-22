package acceptance

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Signable is anything whose body can be bound to a key: profiles, challenges and
// gate reports all publish the same way.
type Signable interface {
	// BodyForSignature returns the canonical bytes a signature covers. The
	// signature fields themselves are always excluded, so signing twice over the
	// same content yields the same digest.
	BodyForSignature() ([]byte, error)
	SetSignature(*Signature)
	GetSignature() *Signature
	SetKeyInfo(algorithm, keyID, publicKey, signedAt string)
}

var _ Signable = (*Profile)(nil)
var _ Signable = (*Challenge)(nil)

// SetSignature attaches a signature to a profile.
func (p *Profile) SetSignature(signature *Signature) { p.Signature = signature }

// GetSignature returns the attached signature.
func (p Profile) GetSignature() *Signature { return p.Signature }

// SetKeyInfo records the signing identity before the value is hashed.
func (p *Profile) SetKeyInfo(algorithm, keyID, publicKey, signedAt string) {
	p.Signature = &Signature{
		Algorithm: algorithm,
		KeyID:     keyID,
		PublicKey: publicKey,
		SignedAt:  signedAt,
	}
}

// BodyForSignature returns the canonical bytes a challenge signature covers.
func (c *Challenge) BodyForSignature() ([]byte, error) {
	body := *c
	body.Signature = nil
	return marshalBody(body)
}

// SetSignature attaches a signature to a challenge.
func (c *Challenge) SetSignature(signature *Signature) { c.Signature = signature }

// GetSignature returns the challenge signature.
func (c Challenge) GetSignature() *Signature { return c.Signature }

// SetKeyInfo records the signing identity on a challenge.
func (c *Challenge) SetKeyInfo(algorithm, keyID, publicKey, signedAt string) {
	c.Signature = &Signature{
		Algorithm: algorithm,
		KeyID:     keyID,
		PublicKey: publicKey,
		SignedAt:  signedAt,
	}
}

// GateReport also carries a signature so a reviewer can hand the gate result to
// someone else without handing over the keys.

// BodyForSignature returns the canonical gate body.
func (g *GateReport) BodyForSignature() ([]byte, error) {
	body := *g
	body.Signature = nil
	return marshalBody(body)
}

// SetSignature attaches a signature to a gate report.
func (g *GateReport) SetSignature(signature *Signature) { g.Signature = signature }

// GetSignature returns the gate signature.
func (g GateReport) GetSignature() *Signature { return g.Signature }

// SetKeyInfo records the signing identity on a gate report.
func (g *GateReport) SetKeyInfo(algorithm, keyID, publicKey, signedAt string) {
	g.Signature = &Signature{
		Algorithm: algorithm,
		KeyID:     keyID,
		PublicKey: publicKey,
		SignedAt:  signedAt,
	}
}

var _ Signable = (*GateReport)(nil)

// marshalBody canonicalizes a value and drops the signature field, which is how
// every signable artifact avoids self-reference.
func marshalBody(value any) ([]byte, error) {
	raw, err := evidence.MarshalValue(value)
	if err != nil {
		return nil, err
	}
	canonical, err := evidence.Canonical(raw)
	if err != nil {
		return nil, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &doc); err != nil {
		return nil, err
	}
	delete(doc, "signature")
	encoded, err := evidence.MarshalValue(doc)
	if err != nil {
		return nil, err
	}
	return evidence.Canonical(encoded)
}

// VerifyEmbeddedSignature verifies a self-contained Ed25519 signature and its
// key identifier. It establishes integrity, while callers that need authorship
// trust still have to compare the returned signing key with a trust list.
func VerifyEmbeddedSignature(target Signable) error {
	if target == nil || target.GetSignature() == nil {
		return fmt.Errorf("acceptance: artifact has no signature")
	}
	signature := target.GetSignature()
	if signature.Algorithm != "ed25519" {
		return fmt.Errorf("acceptance: unsupported signature algorithm %q", signature.Algorithm)
	}
	public, err := base64.StdEncoding.DecodeString(signature.PublicKey)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return fmt.Errorf("acceptance: signature public key is malformed")
	}
	keyHash := sha256.Sum256(public)
	expectedKeyID := "ed25519:" + hex.EncodeToString(keyHash[:8])
	if signature.KeyID != expectedKeyID {
		return fmt.Errorf("acceptance: signature key id does not match the embedded public key")
	}
	body, err := target.BodyForSignature()
	if err != nil {
		return fmt.Errorf("acceptance: canonicalize signed body: %w", err)
	}
	digest := evidence.HashBytes(body)
	if signature.Digest != digest {
		return fmt.Errorf("acceptance: signed body digest does not match")
	}
	value, err := base64.StdEncoding.DecodeString(signature.Value)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(public), body, value) {
		return fmt.Errorf("acceptance: Ed25519 signature is invalid")
	}
	return nil
}
