package recheck

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The signed outer body protects dependencies and receiver clocks without
// changing the native, independently verifiable signed profile inside it.
type body struct {
	Schema    string             `json:"schema"`
	SignerID  string             `json:"signer_id"`
	StoredAt  time.Time          `json:"stored_at"`
	ExpiresAt time.Time          `json:"expires_at"`
	Pins      pins               `json:"pins"`
	Profile   acceptance.Profile `json:"profile"`
}
type entry struct {
	Body      body                  `json:"body"`
	Signature *acceptance.Signature `json:"signature"`
}

func (e *entry) BodyForSignature() ([]byte, error)      { return evidence.CanonicalValue(e.Body) }
func (e *entry) SetSignature(sig *acceptance.Signature) { e.Signature = sig }
func (e *entry) GetSignature() *acceptance.Signature    { return e.Signature }
func (e *entry) SetKeyInfo(algorithm, keyID, publicKey, signedAt string) {
	e.Signature = &acceptance.Signature{Algorithm: algorithm, KeyID: keyID, PublicKey: publicKey, SignedAt: signedAt}
}

func (c candidate) slot() (string, error) {
	key, err := evidence.HashValue(struct{ Tenant, Region, Environment, Binding string }{
		c.pins.Scope.TenantID, c.pins.Scope.Region, c.pins.Scope.Environment, c.pins.BindingID})
	if err != nil {
		return "", err
	}
	return "recheck-" + strings.TrimPrefix(key, evidence.HashPrefix) + ".json", nil
}

func (r receiver) lookup(root *os.Root, name string, c candidate) (*acceptance.Profile, []string) {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, []string{"cold"}
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, []string{"derived_damaged"}
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, []string{"derived_damaged"}
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	var e entry
	if err != nil || decode(raw, &e) != nil || !e.valid() {
		return nil, []string{"derived_damaged"}
	}
	b := e.Body
	anchor, known := r.anchors[b.SignerID]
	if !known {
		return nil, []string{"trust_rotated"}
	}
	pub, active := r.active[b.SignerID]
	if !active {
		if !anchor.Window.RevokedAt.IsZero() && !r.Now.Before(anchor.Window.RevocationKnownAt) && !r.Now.Before(anchor.Window.RevokedAt) {
			return nil, []string{"trust_revoked"}
		}
		return nil, []string{"trust_expired"}
	}
	if !trusted(&e, pub) || !trusted(&b.Profile, pub) {
		return nil, []string{"derived_damaged"}
	}
	var reasons []string
	if b.StoredAt.After(r.Now) {
		reasons = append(reasons, "receiver_clock_rollback")
	}
	if !r.Now.Before(b.ExpiresAt) {
		reasons = append(reasons, "receipt_expired")
	}
	if !anchor.Window.Covers(b.StoredAt, r.Now) {
		reasons = append(reasons, "trust_window_changed")
	}
	if b.SignerID != r.SignerID {
		reasons = append(reasons, "trust_rotated")
	}
	reasons = append(reasons, b.Pins.changes(c.pins)...)
	if len(reasons) != 0 {
		return nil, reasons
	}
	if !c.eligible(&b.Profile) {
		return nil, []string{"evidence_level_mismatch"}
	}
	// The public result equals BuildProfile exactly. Only the stored copy is
	// signed so --full and hits are comparable without dropping any verdict.
	b.Profile.Signature = nil
	return &b.Profile, nil
}

func (e *entry) valid() bool {
	b, p := e.Body, e.Body.Profile
	if e.Signature == nil || p.Signature == nil || b.Schema != cacheSchema || b.SignerID != e.Signature.KeyID ||
		b.SignerID != p.Signature.KeyID || b.Pins.TTLSeconds < 1 || b.Pins.TTLSeconds > 86400 ||
		b.StoredAt.Before(b.Pins.At) || !b.ExpiresAt.Equal(b.StoredAt.Add(time.Duration(b.Pins.TTLSeconds)*time.Second)) ||
		p.PlanID != b.Pins.Plan || p.PolicyDigest != b.Pins.Policy || p.BundleDigest != b.Pins.Eligible ||
		p.GeneratedAt != b.Pins.At.UTC().Format(time.RFC3339) || p.Tool != b.Pins.Verifier || len(p.Receipts) == 0 ||
		p.CheckIntegrity() != nil || acceptance.VerifyEmbeddedSignature(e) != nil || acceptance.VerifyEmbeddedSignature(&p) != nil {
		return false
	}
	for _, receipt := range p.Receipts {
		if receipt.Schema != acceptance.ReceiptSchema || receipt.BundleDigest != p.BundleDigest || receipt.EvaluatedAt != p.GeneratedAt {
			return false
		}
	}
	return true
}

func trusted(doc acceptance.Signable, pub attestation.Trust) bool {
	result, err := attestation.Verify(doc, pub)
	return err == nil && result.Valid && result.Trusted && !result.SelfSigned && result.KeyID == pub.KeyID
}

func (c candidate) eligible(p *acceptance.Profile) bool {
	if len(p.Receipts) != len(c.plan.Claims) {
		return false
	}
	for i, receipt := range p.Receipts {
		if receipt.ClaimID != c.plan.Claims[i].ID || len(receipt.Verdicts) != len(c.plan.Claims[i].Verifiers) {
			return false
		}
		verified := false
		for _, v := range receipt.Verdicts {
			if v.Evidence != acceptance.EvidenceVerified {
				continue
			}
			if len(v.EvidenceIDs) == 0 {
				return false
			}
			verified = true
			for _, id := range v.EvidenceIDs {
				item, ok := c.bundle.Find(id)
				if !ok || !item.Local() || !item.Integrity("").Verified() {
					return false
				}
			}
		}
		if receipt.Evidence == acceptance.EvidenceVerified && !verified {
			return false
		}
	}
	return true
}

func (old pins) changes(now pins) []string {
	var reasons []string
	add := func(changed bool, code string) {
		if changed {
			reasons = append(reasons, code)
		}
	}
	add(old.Scope != now.Scope, "scope_mismatch")
	add(old.BindingID != now.BindingID, "binding_mismatch")
	add(old.Subject != now.Subject, "subject_changed")
	add(old.Evidence != now.Evidence, "evidence_changed")
	add(old.Eligible != now.Eligible && old.Evidence == now.Evidence, "eligibility_changed")
	add(old.Sources != now.Sources, "sources_changed")
	add(old.Grants != now.Grants, "grants_changed")
	add(old.Policy != now.Policy, "policy_changed")
	add(old.Plan != now.Plan && old.Subject == now.Subject && old.Policy == now.Policy, "plan_changed")
	add(!old.At.Equal(now.At), "evaluation_time_changed")
	add(old.Verifier != now.Verifier || old.Engine != now.Engine, "verifier_changed")
	add(old.Trust != now.Trust, "trust_context_changed")
	add(old.TTLSeconds != now.TTLSeconds, "lifetime_changed")
	return reasons
}

func privateFile(id string) string {
	return "demo-" + strings.TrimPrefix(id, "ed25519:") + ".private.pem"
}

func (r receiver) publish(root *os.Root, name string, c candidate, profile acceptance.Profile) error {
	// SignerID was derived from the registered public key, never a request path.
	path := filepath.Join(r.keyDir, privateFile(r.SignerID))
	if _, err := readRegular(path, 4096); err != nil {
		return err
	}
	key, err := attestation.LoadPrivate(path)
	if err != nil || key.KeyID != r.SignerID || key.Principal != r.active[r.SignerID].Principal {
		return errors.New("receiver signing key does not match current trust")
	}
	if err := attestation.Sign(&profile, key); err != nil {
		return err
	}
	e := entry{Body: body{Schema: cacheSchema, SignerID: r.SignerID, StoredAt: r.Now,
		ExpiresAt: r.Now.Add(time.Duration(r.TTLSeconds) * time.Second), Pins: c.pins, Profile: profile}}
	if err := attestation.Sign(&e, key); err != nil {
		return err
	}
	if !e.valid() || !trusted(&e, r.active[r.SignerID]) {
		return errors.New("failed to verify newly signed receiver result")
	}
	raw, err := json.Marshal(e)
	if err != nil || len(raw) > maxBytes {
		return errors.New("receiver entry exceeds local size limit")
	}
	stage := ".recheck-stage-" + rand.Text()
	f, err := root.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer root.Remove(stage)
	_, writeErr := f.Write(raw)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	return root.Rename(stage, name)
}
