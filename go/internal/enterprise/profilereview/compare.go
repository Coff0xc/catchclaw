package profilereview

import (
	"slices"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/presentation"
)

func compare(original, recomputed *acceptance.Profile, before, after *acceptance.SemanticSnapshot) Result {
	if after == nil || after.ProfileID != recomputed.ProfileID {
		return reject("replay_invalid")
	}
	changed := map[string]bool{}
	if before != nil {
		diff, err := acceptance.CompareSemantics(*before, *after)
		if err != nil {
			return reject("snapshot_mismatch")
		}
		for _, c := range diff {
			changed[c.ClaimID] = true
		}
	}
	fps := map[string]string{}
	for _, f := range after.Claims {
		fps[f.ClaimID] = f.Fingerprint
	}
	originalFacts := presentation.FromDecision(*original, original.Decision)
	currentFacts := presentation.FromDecision(*recomputed, recomputed.Decision)
	hash, err := evidence.HashValue(currentFacts)
	if err != nil {
		return reject("replay_invalid")
	}
	out := Result{Schema: ResultSchema, State: Reproduced, Reason: "consistent", ProfileID: original.ProfileID, FactsDigest: hash, ComparedSnapshot: before != nil}
	if original.ProfileID != recomputed.ProfileID {
		out.Differences = append(out.Differences, "profile_identity")
	}
	if !same(original.Coverage, recomputed.Coverage) {
		out.Differences = append(out.Differences, "coverage")
	}
	if !same(original.Decision, recomputed.Decision) {
		out.Differences = append(out.Differences, "decision")
	}
	if !same(originalFacts.Messages, currentFacts.Messages) {
		out.Differences = append(out.Differences, "decision_messages")
	}
	if original.Notes != recomputed.Notes || !slices.Equal(original.Warnings, recomputed.Warnings) {
		out.Differences = append(out.Differences, "annotations")
	}
	for i, old := range original.Receipts {
		got, ok := recomputed.Receipt(old.ClaimID)
		if !ok || !evidence.IsHash(fps[old.ClaimID]) {
			return reject("replay_invalid")
		}
		row := ClaimResult{Index: i + 1, ClaimDigest: evidence.HashBytes([]byte(old.ClaimID)), Fingerprint: fps[old.ClaimID],
			Differences: receiptDifferences(old, got, changed[old.ClaimID])}
		if len(row.Differences) > 0 {
			out.State = Different
		}
		out.Claims = append(out.Claims, row)
	}
	if len(out.Differences) > 0 || out.State == Different {
		out.State, out.Reason = Different, "differences_found"
	}
	return out
}

// The order is part of the machine response. Only field names leave the
// review host, even if a producer embedded sensitive text in a verdict.
func receiptDifferences(old, got acceptance.Receipt, changed bool) []string {
	fields := []string{}
	add := func(name string, differs bool) {
		if differs {
			fields = append(fields, name)
		}
	}
	add("evidence", old.Evidence != got.Evidence)
	add("security", old.Security != got.Security)
	add("outcome", old.Outcome != got.Outcome)
	add("evidence_refs", !slices.Equal(old.EvidenceIDs, got.EvidenceIDs))
	add("verdicts", !same(old.Verdicts, got.Verdicts))
	add("trials", !same(old.Trials, got.Trials))
	add("conflicts", !same(old.Conflicts, got.Conflicts))
	add("integrity", old.Integrity != got.Integrity)
	add("pins", !same(old.Pins, got.Pins))
	add("missing", !slices.Equal(old.Missing, got.Missing))
	add("gaps", !slices.Equal(old.Gaps, got.Gaps))
	add("conditions", !slices.Equal(old.Conditions, got.Conditions))
	add("follow_ups", !slices.Equal(old.FollowUps, got.FollowUps))
	add("explanation", !slices.Equal(old.Explain, got.Explain))
	add("evaluated_at", old.EvaluatedAt != got.EvaluatedAt)
	add("receipt_hash", old.ReceiptHash != got.ReceiptHash)
	add("semantic_fingerprint", changed)
	return fields
}
