package profilereview

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func same(a, b any) bool {
	left, e1 := evidence.HashValue(a)
	right, e2 := evidence.HashValue(b)
	return e1 == nil && e2 == nil && left == right
}

func signedProfile(raw []byte) (*acceptance.Profile, error) {
	var p acceptance.Profile
	if !document(raw, &p) || p.Signature == nil || p.CheckIntegrity() != nil || acceptance.VerifyEmbeddedSignature(&p) != nil ||
		p.Policy.Validate() != nil || !evidence.IsHash(p.PlanID) || !evidence.IsHash(p.BundleDigest) || len(p.Claims) == 0 ||
		len(p.Claims) > maxClaims || len(p.Claims) != len(p.Receipts) || p.TrialBudget < 0 {
		return nil, errLocal
	}
	policyDigest, err := evidence.HashValue(p.Policy)
	if err != nil || policyDigest != p.PolicyDigest {
		return nil, errLocal
	}
	claims := map[string]bool{}
	for _, c := range p.Claims {
		if c.Validate() != nil || claims[c.ID] || len(c.Verifiers) > 32 {
			return nil, errLocal
		}
		claims[c.ID] = true
	}
	for _, r := range p.Receipts {
		if !claims[r.ClaimID] || r.BundleDigest != p.BundleDigest || r.Schema != acceptance.ReceiptSchema ||
			!acceptance.ValidEvidence(string(r.Evidence)) || !acceptance.ValidSecurity(string(r.Security)) {
			return nil, errLocal
		}
		delete(claims, r.ClaimID)
	}
	return &p, nil
}

func matchingPlan(raw []byte, p *acceptance.Profile) (*acceptance.Plan, error) {
	var plan acceptance.Plan
	if !document(raw, &plan) || plan.CheckIdentity() != nil || plan.Validate() != nil ||
		plan.PlanID != p.PlanID || !same(plan.Subject, p.Subject) || !same(plan.Policy, p.Policy) || !same(plan.Claims, p.Claims) {
		return nil, errLocal
	}
	return &plan, nil
}

// Reject file-backed payloads before any code path capable of opening
// them. Re-importing via LoadEvidencePaths would change lineage or time.
func matchingBundle(raw []byte, p *acceptance.Profile) (*evidence.Bundle, error) {
	var b evidence.Bundle
	if !document(raw, &b) || b.Schema != evidence.BundleSchema || len(b.Items) > maxItems ||
		strings.TrimSpace(b.Subject) != strings.TrimSpace(p.Subject.Name+" "+p.Subject.Version) {
		return nil, errLocal
	}
	items := make(map[string]bool, len(b.Items))
	for _, item := range b.Items {
		if payload := item.Payload; payload != nil && (payload.Ref != "" || payload.Encoding == evidence.EncodingFileRef) {
			return nil, errLocal
		}
		items[item.ID] = true
	}
	digest, err := b.Digest()
	if err != nil || digest != p.BundleDigest || b.Validate() != nil {
		return nil, errLocal
	}
	contains := func(ids []string) bool {
		for _, id := range ids {
			if !items[id] {
				return false
			}
		}
		return true
	}
	for _, r := range p.Receipts {
		if !contains(r.EvidenceIDs) {
			return nil, errLocal
		}
		for _, v := range r.Verdicts {
			if !contains(v.EvidenceIDs) {
				return nil, errLocal
			}
		}
	}
	return &b, nil
}

// The optional semantic snapshot is not signed. Its entire file is
// pinned by the external manifest digest, and its results are recomputed.
func matchingSnapshot(raw []byte, p *acceptance.Profile) (*acceptance.SemanticSnapshot, error) {
	var s acceptance.SemanticSnapshot
	if !document(raw, &s) || s.ProfileID != p.ProfileID || s.ProductID != p.Subject.ProductID || s.Subject != p.Subject.Name ||
		len(s.Claims) != len(p.Claims) {
		return nil, errLocal
	}
	if _, err := acceptance.CompareSemantics(s, s); err != nil {
		return nil, errLocal
	}
	for _, row := range s.Claims {
		if _, ok := p.Claim(row.ClaimID); !ok {
			return nil, errLocal
		}
	}
	return &s, nil
}

// Pack preserves every signed byte. Embedded verification only protects
// transport consistency. A separate recipient must supply trust to Check.
func Pack(request PackRequest) Result {
	raw, err := external(request.Profile, "", maxProfile)
	if err != nil {
		return reject("profile_unavailable")
	}
	p, err := signedProfile(raw)
	if err != nil {
		return reject("invalid_profile")
	}
	bundle, err := external(request.Bundle, "", evidence.MaxBundleBytes)
	if err != nil {
		return reject("evidence_unavailable")
	}
	if _, err = matchingBundle(bundle, p); err != nil {
		return reject("evidence_mismatch")
	}
	files := map[string][]byte{profileName: raw, bundleName: bundle}
	m := manifest{Schema: ManifestSchema, Mode: "synthetic", Profile: evidence.HashBytes(raw), Bundle: evidence.HashBytes(bundle)}
	if request.Semantics != "" {
		snapshot, e := external(request.Semantics, "", maxNotes)
		if e != nil {
			return reject("snapshot_unavailable")
		}
		if _, e = matchingSnapshot(snapshot, p); e != nil {
			return reject("snapshot_mismatch")
		}
		m.Semantics = evidence.HashBytes(snapshot)
		files[semanticName] = snapshot
	}
	header, err := json.Marshal(m)
	if err != nil {
		return reject("invalid_manifest")
	}
	files[manifestName] = header
	if writeDirectory(request.Out, files) != nil {
		return reject("output_unavailable")
	}
	return Result{Schema: ResultSchema, State: Packed, Reason: "created", ProfileID: p.ProfileID, ManifestDigest: evidence.HashBytes(header)}
}

func (policy Policy) status(now time.Time) string {
	// Earlier plans can omit ProductID. The policy must still explicitly
	// state the empty value and match the exact signed subject and plan.
	if policy.Schema != PolicySchema || policy.Mode != "synthetic" || !evidence.IsHash(policy.ManifestDigest) ||
		!evidence.IsHash(policy.ProfileID) || !evidence.IsHash(policy.PlanID) || strings.TrimSpace(policy.SubjectName) == "" ||
		policy.Principal == "" || policy.KeyID == "" || policy.PublisherVersion == "" || policy.ReviewerVersion == "" ||
		(policy.PromptfooMapDigest != "" && !evidence.IsHash(policy.PromptfooMapDigest)) ||
		now.IsZero() || policy.ValidFrom.IsZero() || !policy.ValidFrom.Before(policy.ValidUntil) {
		return "policy_invalid"
	}
	if !policy.RevokedAt.IsZero() && !now.Before(policy.RevokedAt) {
		return "revoked"
	}
	if now.Before(policy.ValidFrom) {
		return "not_yet_valid"
	}
	if !now.Before(policy.ValidUntil) {
		return "expired"
	}
	return ""
}
