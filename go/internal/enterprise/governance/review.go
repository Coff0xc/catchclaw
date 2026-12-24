package governance

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const fixtureActor = "synthetic-independent-reviewer"

// Public verification identity for the bundled review records only.
//
//go:embed synthetic-review-signer.pem
var reviewSigner []byte

func (d *SignedDecision) BodyForSignature() ([]byte, error) { return evidence.CanonicalValue(d.Body) }
func (d *SignedDecision) SetKeyInfo(algorithm, keyID, publicKey, signedAt string) {
	d.Signature = &acceptance.Signature{Algorithm: algorithm, KeyID: keyID, PublicKey: publicKey, SignedAt: signedAt}
}
func (d *SignedDecision) SetSignature(s *acceptance.Signature) { d.Signature = s }
func (d *SignedDecision) GetSignature() *acceptance.Signature  { return d.Signature }

func signature(d *SignedDecision) string {
	s := d.Signature
	root, err := attestation.ParsePublicPEM(reviewSigner)
	if err != nil || root.Principal != fixtureActor || s.PublicKey != "" || s.KeyID != root.KeyID {
		return "untrusted"
	}
	if s.Algorithm != attestation.Algorithm || s.Description != "" || s.TrustNote != "" ||
		s.SignedAt != d.Body.IssuedAt.Format(time.RFC3339Nano) || !evidence.IsHash(s.Digest) ||
		len(s.Value) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return "invalid"
	}
	value, err := base64.StdEncoding.DecodeString(s.Value)
	if err != nil || len(value) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(value) != s.Value {
		return "invalid"
	}
	verified, err := attestation.Verify(d, *root)
	if err != nil || !verified.Valid || !verified.Trusted || verified.SelfSigned || verified.Principal != fixtureActor {
		return "invalid"
	}
	return "trusted"
}

func (r *Report) check(in *Input, source *regression.Input, now *Snapshot, complete bool) {
	d := in.Review
	if d == nil || d.Signature == nil || d.Body.KnownAt.After(in.KnownAt) || d.Body.IssuedAt.After(in.At) {
		r.SignatureState = "missing"
		r.status("pending", "decision_missing")
		return
	}
	r.SignatureState = signature(d)
	if r.SignatureState != "trusted" {
		r.status("invalid", "signature_"+r.SignatureState)
		return
	}
	b := &d.Body
	if b.Schema != DecisionSchema || b.Mode != "synthetic" || b.Scope != in.Scope {
		r.status("invalid", "review_scope_mismatch")
		return
	}
	if b.ActorRef != fixtureActor || !independent(b.ActorRef, b.Reviewed.Release, source) || !independent(b.ActorRef, in.Release, source) {
		r.status("invalid", "reviewer_not_independent")
		return
	}
	if !refs(b.RecordID) || (b.Decision != "accept_residual" && b.Decision != "reject") ||
		!stamps(b.Reviewed.At, b.Reviewed.KnownAt, b.IssuedAt, b.KnownAt, b.DueAt) ||
		b.Reviewed.KnownAt.Before(b.Reviewed.At) || !b.IssuedAt.After(b.Reviewed.KnownAt) ||
		b.KnownAt.Before(b.IssuedAt) || !b.DueAt.After(b.IssuedAt) {
		r.status("invalid", "inconsistent_decision")
		return
	}
	r.Decision = b
	r.Changes = differences(&b.Reviewed, now)
	switch {
	case len(r.Changes) > 0:
		r.status("changed", "reviewed_material_changed")
	case !complete:
		r.status("pending", "incomplete_evidence")
	case b.Decision == "reject":
		// Passing a renewal date cannot turn a rejection into acceptance.
		r.status("rejected", "residual_rejected")
	case !in.KnownAt.Before(b.DueAt):
		r.status("expired", "renewal_due")
	default:
		r.status("recorded", "residual_recorded")
	}
}

func differences(a, b *Snapshot) []string {
	out := []string{}
	for _, field := range []struct {
		name    string
		changed bool
	}{
		{"use_ref", a.Release.UseRef != b.Release.UseRef},
		{"provider_ref", a.Release.ProviderRef != b.Release.ProviderRef},
		{"release_ref", a.Release.ReleaseRef != b.Release.ReleaseRef},
		{"owner_ref", a.Release.OwnerRef != b.Release.OwnerRef},
		{"baseline_id", a.Release.BaselineID != b.Release.BaselineID},
		{"model", a.Config.Model != b.Config.Model},
		{"model_revision", a.Config.ModelRevision != b.Config.ModelRevision},
		{"model_config", a.Config.ModelConfig != b.Config.ModelConfig},
		{"policy_version", a.Config.PolicyVersion != b.Config.PolicyVersion},
		{"sampling_version", a.Config.SamplingVersion != b.Config.SamplingVersion},
		{"scorer", a.Config.Scorer != b.Config.Scorer || a.Config.ScorerVersion != b.Config.ScorerVersion || a.Config.Direction != b.Config.Direction},
		{"expected_epochs", a.Config.ExpectedEpochs != b.Config.ExpectedEpochs},
		{"evaluation_cutoffs", a.At != b.At || a.KnownAt != b.KnownAt},
		{"plan", a.PlanDigest != b.PlanDigest},
		{"source", a.InputDigest != b.InputDigest},
		{"facts", a.FactsDigest != b.FactsDigest},
		{"groups", a.GroupsDigest != b.GroupsDigest},
		{"impacts", a.ImpactsDigest != b.ImpactsDigest},
		{"limitations", a.LimitationsDigest != b.LimitationsDigest},
		{"summary", a.Summary != b.Summary},
	} {
		if field.changed {
			out = append(out, field.name)
		}
	}
	return out
}
