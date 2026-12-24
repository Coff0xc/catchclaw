// Package attestation adds offline cryptographic signatures to acceptance
// artifacts.
//
// There is no service, no account and no trusted third party here. Keys are
// Ed25519, stored as local PEM files, and verification only ever needs the
// artifact plus a public key. A publisher who loses their key loses nothing but
// the ability to sign the next release; a reviewer who distrusts a key can simply
// not list it as trusted.
package attestation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Algorithm is the only signing algorithm implemented. It is recorded explicitly
// in every signature so a future algorithm cannot be confused with this one.
const Algorithm = "ed25519"

// ErrKey reports a key that cannot be read or used.
var ErrKey = errors.New("attestation: invalid key")

// Key is an Ed25519 signing key pair with a stable identifier.
type Key struct {
	KeyID     string
	Principal string
	Public    ed25519.PublicKey
	Private   ed25519.PrivateKey
}

// Trust is a public key a reviewer is willing to believe.
type Trust struct {
	KeyID     string
	Principal string
	Public    ed25519.PublicKey
}

// Generate creates a new signing key.
func Generate(principal string) (*Key, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("attestation: generate key: %w", err)
	}
	return &Key{
		KeyID:     KeyID(public),
		Principal: principal,
		Public:    public,
		Private:   private,
	}, nil
}

// KeyID derives the stable identifier of a public key.
func KeyID(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return Algorithm + ":" + hex.EncodeToString(sum[:8])
}

// AsTrust returns the trust entry for this key.
func (k *Key) AsTrust() Trust {
	return Trust{KeyID: k.KeyID, Principal: k.Principal, Public: k.Public}
}

// SavePrivate writes the key pair as PKCS#8 PEM with owner-only permissions.
func (k *Key) SavePrivate(path string) error {
	encoded, err := x509.MarshalPKCS8PrivateKey(k.Private)
	if err != nil {
		return err
	}
	block := &pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Key-Id": k.KeyID, "Principal": k.Principal}, Bytes: encoded}
	return writeOwnerOnly(path, pem.EncodeToMemory(block))
}

// SavePublic writes the public half as PEM.
func (k *Key) SavePublic(path string) error {
	return writeOwnerOnly(path, PublicPEM(k.Public, k.KeyID, k.Principal))
}

// PublicPEM encodes a public key for sharing.
func PublicPEM(public ed25519.PublicKey, keyID string, principal ...string) []byte {
	encoded, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil
	}
	headers := map[string]string{}
	if keyID != "" {
		headers["Key-Id"] = keyID
	}
	if len(principal) > 0 && strings.TrimSpace(principal[0]) != "" {
		headers["Principal"] = strings.TrimSpace(principal[0])
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: headers, Bytes: encoded})
}

func writeOwnerOnly(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("attestation: write %s: %w", path, err)
	}
	return nil
}

// LoadPrivate reads a signing key from a PEM file.
func LoadPrivate(path string) (*Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%w: %s has no PEM block", ErrKey, path)
	}
	switch block.Type {
	case "PRIVATE KEY", "ED25519 PRIVATE KEY":
	default:
		return nil, fmt.Errorf("%w: unexpected PEM type %q", ErrKey, block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	private, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: %s is not an Ed25519 key", ErrKey, path)
	}
	public, ok := private.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: cannot derive the public half", ErrKey)
	}
	key := &Key{KeyID: KeyID(public), Public: public, Private: private, Principal: block.Headers["Principal"]}
	if declared := block.Headers["Key-Id"]; declared != "" && declared != key.KeyID {
		return nil, fmt.Errorf("%w: file declares key id %s but the key is %s", ErrKey, declared, key.KeyID)
	}
	return key, nil
}

// LoadPublic reads a trusted public key.
func LoadPublic(path string) (*Trust, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%w: %s has no PEM block", ErrKey, path)
	}
	return publicBlock(block, path)
}

// ParsePublicPEM reads one pinned public identity from a bundled PEM file.
// Embedded trust roots must name both the key and its intended principal.
// LoadPublic retains the original local-file compatibility rules.
func ParsePublicPEM(data []byte) (*Trust, error) {
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 ||
		!bytes.HasPrefix(data, []byte("-----BEGIN PUBLIC KEY-----")) ||
		bytes.Count(data, []byte("-----BEGIN ")) != 1 || block.Headers["Key-Id"] == "" ||
		strings.TrimSpace(block.Headers["Principal"]) == "" {
		return nil, fmt.Errorf("%w: expected one named public identity", ErrKey)
	}
	return publicBlock(block, "embedded public identity")
}

func publicBlock(block *pem.Block, path string) (*Trust, error) {
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	public, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: %s is not an Ed25519 public key", ErrKey, path)
	}
	keyID := KeyID(public)
	if declared := block.Headers["Key-Id"]; declared != "" && declared != keyID {
		return nil, fmt.Errorf("%w: file declares key id %s but the key is %s", ErrKey, declared, keyID)
	}
	return &Trust{
		KeyID:     keyID,
		Principal: block.Headers["Principal"],
		Public:    public,
	}, nil
}

// Sign attaches a signature to a profile, challenge or gate report. The signature
// covers the canonical body, not the pretty-printed file, so reformatting an
// artifact never breaks it and editing one always does.
func Sign(target acceptance.Signable, key *Key) error {
	if target == nil || key == nil {
		return fmt.Errorf("attestation: sign needs both an artifact and a key")
	}
	if profile, ok := target.(*acceptance.Profile); ok {
		if err := profile.CheckIntegrity(); err != nil {
			return fmt.Errorf("attestation: refuse to sign an invalid profile: %w", err)
		}
	}
	body, err := target.BodyForSignature()
	if err != nil {
		return fmt.Errorf("attestation: canonicalize body: %w", err)
	}
	if len(body) > evidence.MaxBundleBytes {
		return fmt.Errorf("attestation: artifact body too large to sign (%d bytes)", len(body))
	}
	target.SetKeyInfo(Algorithm, key.KeyID, base64.StdEncoding.EncodeToString(key.Public), evidence.Now())
	signature := ed25519.Sign(key.Private, body)
	target.SetSignature(&acceptance.Signature{
		KeyID:       key.KeyID,
		Algorithm:   Algorithm,
		PublicKey:   base64.StdEncoding.EncodeToString(key.Public),
		SignedAt:    evidence.Now(),
		Value:       base64.StdEncoding.EncodeToString(signature),
		Digest:      evidence.HashBytes(body),
		Description: key.Principal,
	})
	return nil
}

// Result is the outcome of checking one signature.
type Result struct {
	Valid      bool   `json:"valid"`
	KeyID      string `json:"key_id,omitempty"`
	Principal  string `json:"principal,omitempty"`
	Trusted    bool   `json:"trusted"`
	SelfSigned bool   `json:"self_signed"`
	Reason     string `json:"reason"`
	Digest     string `json:"digest,omitempty"`
}

// Verify checks an artifact signature. Without a trust list the embedded public
// key is used, which proves the body was not edited after signing and that the key
// matches the key id, but says nothing about who owns the key: the result is
// reported as self-signed rather than trusted.
func Verify(target acceptance.Signable, trusted ...Trust) (*Result, error) {
	if target == nil {
		return nil, fmt.Errorf("attestation: nothing to verify")
	}
	signature := target.GetSignature()
	if signature == nil {
		return nil, fmt.Errorf("attestation: artifact carries no signature")
	}
	result := &Result{KeyID: signature.KeyID, Principal: signature.Description, Digest: signature.Digest}
	if signature.Algorithm != Algorithm {
		result.Reason = "unsupported signature algorithm " + signature.Algorithm
		return result, nil
	}
	body, err := target.BodyForSignature()
	if err != nil {
		return nil, fmt.Errorf("attestation: canonicalize body: %w", err)
	}
	if signature.Digest != "" && signature.Digest != evidence.HashBytes(body) {
		result.Reason = "the artifact body no longer matches the signed digest"
		result.Digest = evidence.HashBytes(body)
		return result, nil
	}
	value, err := base64.StdEncoding.DecodeString(signature.Value)
	if err != nil {
		result.Reason = "signature is not valid base64"
		return result, nil
	}

	candidates := trusted
	if len(candidates) == 0 && signature.PublicKey != "" {
		embedded, err := base64.StdEncoding.DecodeString(signature.PublicKey)
		if err != nil || len(embedded) != ed25519.PublicKeySize {
			result.Reason = "embedded public key is malformed"
			return result, nil
		}
		candidates = []Trust{{KeyID: KeyID(embedded), Public: ed25519.PublicKey(embedded)}}
		result.SelfSigned = true
	}
	if len(candidates) == 0 {
		result.Reason = "no public key is available to verify against"
		return result, nil
	}
	for _, candidate := range candidates {
		if signature.KeyID != "" && candidate.KeyID != signature.KeyID {
			continue
		}
		if len(candidate.Public) != ed25519.PublicKeySize {
			continue
		}
		if !ed25519.Verify(candidate.Public, body, value) {
			continue
		}
		result.Valid = true
		result.KeyID = candidate.KeyID
		result.Digest = evidence.HashBytes(body)
		if !result.SelfSigned {
			result.Trusted = true
			if candidate.Principal != "" {
				result.Principal = candidate.Principal
			}
			result.Reason = "signature verified against a trusted key"
		} else {
			result.Reason = "signature verified; key was not in the trust list, so authorship is self-asserted"
		}
		return result, nil
	}
	if result.SelfSigned {
		result.Reason = "the embedded key does not verify the signature"
		return result, nil
	}
	result.Reason = "no trusted key matches this signature"
	return result, nil
}

// VerifyProfile additionally checks that the profile identity and every receipt
// hash still match their content.
func VerifyProfile(profile *acceptance.Profile, trusted ...Trust) (*Result, error) {
	if profile == nil {
		return nil, fmt.Errorf("attestation: no profile")
	}
	if err := profile.CheckIntegrity(); err != nil {
		return nil, err
	}
	return Verify(profile, trusted...)
}

// Fingerprint renders a key id for display and badge text.
func Fingerprint(keyID string) string {
	return strings.TrimPrefix(keyID, Algorithm+":")
}
