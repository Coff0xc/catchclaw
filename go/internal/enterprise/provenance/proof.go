package provenance

import (
	_ "embed"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	proofSchema     = "catchclaw.synthetic-build-receipt/v1"
	approvedBuilder = "https://builder.example.invalid/pipeline/v1"
	approvedProcess = "https://build.example.invalid/recipe/v1"
)

// Public verification identity for the bundled synthetic receipts only.
//
//go:embed synthetic-build-signer.pem
var buildSigner []byte

// Only the receipt is signed. Collection time describes delivery and never
// extends the protected deadline. The input cannot supply a trust root.
func (p *Proof) BodyForSignature() ([]byte, error) { return evidence.CanonicalValue(p.Receipt) }
func (p *Proof) SetKeyInfo(algorithm, keyID, publicKey, signedAt string) {
	p.Signature = &acceptance.Signature{Algorithm: algorithm, KeyID: keyID, PublicKey: publicKey, SignedAt: signedAt}
}
func (p *Proof) SetSignature(s *acceptance.Signature) { p.Signature = s }
func (p *Proof) GetSignature() *acceptance.Signature  { return p.Signature }

func (p *Proof) wellFormed() bool {
	_, _, _, ok := acceptance.GenericRelease(p.PURL)
	if p.Schema != proofSchema || !refs(p.TenantID, p.Region, p.Environment, p.Revision, p.PermitRef,
		p.SourceRef, p.SourceID, p.SourceAuthority, p.PermitAuthority) ||
		!p.Valid() || !p.Component.Valid() || !ok || !validDigest(p.StatementDigest) || !validDigest(p.Digest) {
		return false
	}
	s := p.Signature
	if s == nil {
		return true
	}
	return s.Algorithm == attestation.Algorithm && refs(s.KeyID) && s.PublicKey == "" && s.Description == "" &&
		s.TrustNote == "" && s.SignedAt == p.IssuedAt.Format(time.RFC3339Nano) && validDigest(s.Digest) && len(s.Value) <= 128
}

func (r *review) proofStatus() string {
	p := r.in.Proof
	if p == nil || p.Signature == nil || p.KnownAt.After(r.in.KnownAt) {
		return "missing"
	}
	source, ok := r.sources["in-toto"]
	g := r.in.Permit
	if !ok || p.Binding != r.in.Binding || p.PermitRef != g.EvidenceRef || p.PermitAuthority != g.AuthorityRef ||
		p.Component != g.Component || p.PURL != g.PURL || p.Digest != g.Digest || p.SourceRef != source.EvidenceRef ||
		p.SourceID != source.ID || p.SourceAuthority != source.AuthorityRef || p.StatementDigest != source.Digest ||
		p.IssuedAt.Before(source.At) || p.IssuedAt.After(r.in.At) {
		return "mismatch"
	}
	root, err := attestation.ParsePublicPEM(buildSigner)
	if err != nil || root.Principal != "synthetic-build-office" || p.Signature.KeyID != root.KeyID {
		return "untrusted"
	}
	result, err := attestation.Verify(p, *root)
	if err != nil || !result.Valid || !result.Trusted || result.SelfSigned {
		return "invalid"
	}
	if !r.in.KnownAt.Before(p.ExpiresAt) {
		return "expired"
	}
	return "trusted"
}
