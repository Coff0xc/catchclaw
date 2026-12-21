package acceptance

import (
	"encoding/json"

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
