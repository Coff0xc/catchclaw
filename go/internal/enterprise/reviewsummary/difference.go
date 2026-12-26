package reviewsummary

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/challenge"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

type replay struct {
	profile  *acceptance.Profile
	index    *acceptance.BundleIndex
	receipts map[string]acceptance.Receipt
}

// Check this before any bundle validation. Corrections must be self-contained
// and must never cause a payload reference to be opened.
func selfContained(b *evidence.Bundle) bool {
	if b == nil || b.Schema != evidence.BundleSchema {
		return false
	}
	for _, item := range b.Items {
		if p := item.Payload; p != nil && (p.Ref != "" || p.Encoding == evidence.EncodingFileRef) {
			return false
		}
	}
	return true
}

// Both profiles must describe this exact plan. Replay once per bundle,
// regardless of how many claims or independent challenges are in the batch.
func replayProfile(plan *acceptance.Plan, p *acceptance.Profile, b *evidence.Bundle) (replay, string) {
	if p.PlanID != plan.PlanID || !reflect.DeepEqual(p.Subject, plan.Subject) || !reflect.DeepEqual(p.Claims, plan.Claims) {
		return replay{}, "different_claim_scope"
	}
	if !selfContained(b) || b.Subject != strings.TrimSpace(p.Subject.Name+" "+p.Subject.Version) || b.Validate() != nil {
		return replay{}, "evidence_bundle_invalid"
	}
	digest, err := b.Digest()
	if err != nil || digest != p.BundleDigest {
		return replay{}, "evidence_bundle_mismatch"
	}
	at, _ := time.Parse(time.RFC3339, p.GeneratedAt)
	index := acceptance.Index(b)
	result, err := acceptance.Evaluate(context.Background(), plan, index, verifier.NewRegistry(), acceptance.Options{Now: at, Seed: p.Seed, TrialBudget: p.TrialBudget})
	if err != nil {
		return replay{}, "receipt_replay_failed"
	}
	out := replay{profile: p, index: index, receipts: map[string]acceptance.Receipt{}}
	for _, receipt := range result.Receipts {
		out.receipts[receipt.ClaimID] = receipt
	}
	return out, ""
}

type comparison struct {
	plan                *acceptance.Plan
	original, corrected replay
	problem             string
}

func compare(req Request) comparison {
	in := req.Inputs
	c := comparison{plan: in.Plan}
	if req.BaselineBundle == nil {
		c.problem = "original_evidence_required"
		return c
	}
	c.original, c.problem = replayProfile(in.Plan, in.Baseline, req.BaselineBundle)
	if c.problem == "" {
		c.corrected, c.problem = replayProfile(in.Plan, in.Candidate, in.Bundle)
	}
	return c
}

// Match the config verifier's scalar semantics, narrowing to unambiguous
// exact keys and integer values that survive its float64 conversion.
func field(raw json.RawMessage, path string) (string, bool) {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return "", false
	}
	for _, segment := range strings.Split(path, ".") {
		m, ok := value.(map[string]any)
		if !ok || segment == "" || strings.TrimSpace(segment) != segment {
			return "", false
		}
		for key := range m {
			if key != segment && strings.EqualFold(key, segment) {
				return "", false
			}
		}
		value = m[segment]
	}
	switch v := value.(type) {
	case string:
		return v, v != "" && v == strings.TrimSpace(v)
	case bool:
		return strconv.FormatBool(v), true
	case json.Number:
		i, err := v.Int64()
		if err == nil && i > -(1<<53) && i < 1<<53 {
			return strconv.FormatFloat(float64(i), 'g', -1, 64), true
		}
	}
	return "", false
}

type selected struct {
	ref      challenge.EvidenceReference
	item     evidence.Item
	captured time.Time
}

func (r replay) selectField(claim acceptance.Claim, path string) (selected, string) {
	p := r.profile
	reported, ok := p.Receipt(claim.ID)
	rec := r.receipts[claim.ID]
	if !ok || rec.ReceiptHash != reported.ReceiptHash || reported.EvaluatedAt != rec.EvaluatedAt {
		return selected{}, "receipt_replay_mismatch"
	}
	if rec.Evidence != acceptance.EvidenceVerified || rec.Security != acceptance.SecuritySatisfied ||
		rec.Outcome != acceptance.OutcomeAcceptClaim || len(rec.Conflicts)+len(rec.Gaps)+len(rec.Missing) != 0 {
		return selected{}, "verified_configuration_required"
	}
	if len(rec.EvidenceIDs) != 1 || len(rec.Verdicts) != 1 || rec.Verdicts[0].Verifier != verifier.TypeConfig ||
		len(rec.Verdicts[0].EvidenceIDs) != 1 || rec.Verdicts[0].EvidenceIDs[0] != rec.EvidenceIDs[0] {
		return selected{}, "ambiguous_evidence"
	}
	// A second, unselected snapshot is ambiguous even if the verifier
	// found one matching value. Never resolve by appending a preferred row.
	items, excluded := r.index.ForClaim(claim)
	if len(items) != 1 || len(excluded) != 0 || items[0].ID != rec.EvidenceIDs[0] {
		return selected{}, "ambiguous_evidence"
	}
	item := items[0]
	if item.Kind != evidence.KindConfigSnapshot || item.Component != claim.Components[0] ||
		len(item.Controls) != 1 || item.Controls[0] != claim.Controls[0] ||
		len(item.Claims) > 0 && (len(item.Claims) != 1 || item.Claims[0] != claim.ID) ||
		item.Lineage.Trust != evidence.TrustLocal || len(item.Redactions) != 0 || !r.index.IntegrityFor(item.ID).Verified() {
		return selected{}, "evidence_scope_mismatch"
	}
	payload := item.Payload
	if payload == nil || payload.Encoding != evidence.EncodingJSON || len(payload.Inline) == 0 || payload.Data != "" || payload.Text != "" {
		return selected{}, "inline_field_required"
	}
	value, ok := field(payload.Inline, path)
	if !ok {
		return selected{}, "unambiguous_scalar_required"
	}
	observed, err := time.Parse(time.RFC3339, item.CapturedAt)
	at, _ := time.Parse(time.RFC3339, p.GeneratedAt)
	if err != nil || observed.After(at) {
		return selected{}, "observation_time_invalid"
	}
	return selected{item: item, captured: observed, ref: challenge.EvidenceReference{
		ProfileID: p.ProfileID, ProfileDigest: p.Signature.Digest, PublisherKeyID: p.Signature.KeyID,
		BundleDigest: p.BundleDigest, ReceiptHash: rec.ReceiptHash, ItemID: item.ID,
		SelectedValueDigest: evidence.HashBytes([]byte(value)),
	}}, ""
}

func (c comparison) correction(d acceptance.Challenge) (challenge.Correction, string) {
	var none challenge.Correction
	if c.problem != "" {
		return none, c.problem
	}
	base, candidate := c.original.profile, c.corrected.profile
	if d.ProfileID != base.ProfileID || d.ReceiptHash != c.original.receipts[d.ClaimID].ReceiptHash {
		return none, "original_receipt_mismatch"
	}
	filed, _ := time.Parse(time.RFC3339, d.CreatedAt)
	before, _ := time.Parse(time.RFC3339, base.GeneratedAt)
	after, _ := time.Parse(time.RFC3339, candidate.GeneratedAt)
	if filed.Before(before) || !after.After(filed) {
		return none, "correction_time_invalid"
	}
	claim, ok := c.plan.Claim(d.ClaimID)
	if !ok || len(claim.Verifiers) != 1 || claim.Verifiers[0].Type != verifier.TypeConfig {
		return none, "unsupported_claim_verifier"
	}
	params := claim.Verifiers[0].Params
	path := strings.TrimSpace(params["path"])
	if len(claim.Components) != 1 || len(claim.Controls) != 1 || claim.Components[0] == "" || claim.Controls[0] == "" ||
		claim.Control != "" && claim.Control != claim.Controls[0] || path == "" || path != params["path"] ||
		params["component"] != "" && params["component"] != claim.Components[0] {
		return none, "ambiguous_claim_scope"
	}
	matches := 0
	for _, component := range c.plan.Subject.Components {
		if strings.EqualFold(component.BOMRef, claim.Components[0]) {
			if component.BOMRef != claim.Components[0] {
				return none, "ambiguous_claim_scope"
			}
			matches++
		}
	}
	if matches != 1 {
		return none, "ambiguous_claim_scope"
	}
	previous, reason := c.original.selectField(claim, path)
	if reason != "" {
		return none, reason
	}
	current, reason := c.corrected.selectField(claim, path)
	if reason != "" {
		return none, reason
	}
	if previous.item.Target != current.item.Target || previous.item.Source != current.item.Source ||
		previous.item.Lineage.Producer != current.item.Lineage.Producer {
		return none, "observation_scope_changed"
	}
	if previous.ref.SelectedValueDigest == current.ref.SelectedValueDigest || previous.ref.ItemID == current.ref.ItemID ||
		previous.ref.ReceiptHash == current.ref.ReceiptHash {
		return none, "no_relevant_change"
	}
	if !current.captured.After(filed) {
		return none, "observation_predates_challenge"
	}
	claimDigest, err := evidence.HashValue(claim)
	if err != nil {
		return none, "ambiguous_claim_scope"
	}
	return challenge.Correction{
		Schema: challenge.CorrectionSchema, ChallengeDigest: d.Signature.Digest, ChallengerKeyID: d.Signature.KeyID,
		PlanID: c.plan.PlanID, PolicyDigest: candidate.PolicyDigest, ClaimDigest: claimDigest,
		FieldDigest: evidence.HashBytes([]byte(path)), Original: previous.ref, Corrected: current.ref,
	}, ""
}
