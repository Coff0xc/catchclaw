// Package drift compares an acceptance profile against the version that was
// previously accepted.
//
// Drift is the reason a decision has an expiry date. A model route changes, a tool
// schema gains a dangerous parameter, a control loses its evidence, a violation
// rate regresses past the accepted bound: none of these produce a new finding in a
// scanner report, and all of them can make yesterday's acceptance false.
package drift

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Report is the comparison of two profiles.
type Report struct {
	Schema            string                    `json:"schema"`
	GeneratedAt       string                    `json:"generated_at"`
	Subject           string                    `json:"subject"`
	BaselineID        string                    `json:"baseline_profile_id"`
	BaselineGenerated string                    `json:"baseline_generated_at,omitempty"`
	CandidateID       string                    `json:"candidate_profile_id"`
	Findings          []acceptance.DriftFinding `json:"findings"`
	Explain           []string                  `json:"explain"`
}

// Compare diffs a candidate profile against an accepted baseline. bundle, when
// supplied, is the evidence the candidate was evaluated against and decides whether
// a change was re-verified after it happened.
func Compare(baseline, candidate *acceptance.Profile, bundle *evidence.Bundle) (*Report, error) {
	if candidate == nil {
		return nil, fmt.Errorf("drift: candidate profile is required")
	}
	report := &Report{
		Schema:      acceptance.DriftSchema,
		GeneratedAt: evidence.Now(),
		Subject:     candidate.Subject.Name + " " + candidate.Subject.Version,
		CandidateID: candidate.ProfileID,
		Findings:    []acceptance.DriftFinding{},
	}
	if baseline == nil {
		report.Explain = []string{"no accepted baseline supplied: this version has no drift history yet"}
		return report, nil
	}
	report.BaselineID = baseline.ProfileID
	report.BaselineGenerated = baseline.GeneratedAt
	notBefore := parseTime(baseline.GeneratedAt)

	comparePins(baseline, candidate, bundle, notBefore, report)
	compareSubject(baseline, candidate, report)
	compareClaims(baseline, candidate, report)
	compareReceipts(baseline, candidate, report)
	compareCoverage(baseline, candidate, report)
	sort.SliceStable(report.Findings, func(i, j int) bool {
		if report.Findings[i].Kind != report.Findings[j].Kind {
			return report.Findings[i].Kind < report.Findings[j].Kind
		}
		return report.Findings[i].ClaimID < report.Findings[j].ClaimID
	})
	report.Explain = explain(report)
	return report, nil
}

func comparePins(baseline, candidate *acceptance.Profile, bundle *evidence.Bundle, notBefore time.Time, report *Report) {
	before := pinIndex(baseline.Subject.Pins)
	after := pinIndex(candidate.Subject.Pins)
	keys := make([]string, 0, len(before)+len(after))
	for key := range after {
		keys = append(keys, key)
	}
	for key := range before {
		if _, ok := after[key]; !ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		old, hadOld := before[key]
		new, hasNew := after[key]
		kind, ref := splitKey(key)
		switch {
		case hadOld && !hasNew:
			report.add(acceptance.DriftFinding{
				Kind:      driftKindForPin(kind),
				ClaimID:   ref,
				Detail:    fmt.Sprintf("%s pin %s disappeared from the inventory", kind, ref),
				Reverifie: false,
				Severity:  acceptance.SeverityHigh,
			})
		case hasNew && !hadOld:
			report.add(acceptance.DriftFinding{
				Kind:      "pin_added",
				ClaimID:   ref,
				Detail:    fmt.Sprintf("new %s pin %s has no acceptance history", kind, ref),
				Reverifie: false,
				Severity:  acceptance.SeverityMedium,
			})
		case !evidence.EqualHash(old.Digest, new.Digest):
			reverified := reverifiedHere(bundle, captureKind(kind), ref, new.Digest, notBefore)
			report.add(acceptance.DriftFinding{
				Kind:    driftKindForPin(kind),
				ClaimID: ref,
				Detail: fmt.Sprintf("%s changed for %s: accepted %s, now %s", kind, ref,
					evidence.ShortHash(old.Digest), evidence.ShortHash(new.Digest)),
				Reverifie: reverified,
				Severity:  acceptance.SeverityHigh,
			})
		case !sameAttributes(old.Attributes, new.Attributes):
			report.add(acceptance.DriftFinding{
				Kind:      driftKindForPin(kind),
				ClaimID:   ref,
				Detail:    fmt.Sprintf("%s pin %s changed its bound settings", kind, ref),
				Reverifie: reverifiedHere(bundle, captureKind(kind), ref, new.Digest, notBefore),
				Severity:  acceptance.SeverityMedium,
			})
		}
	}
}

func compareSubject(baseline, candidate *acceptance.Profile, report *Report) {
	var changed []string
	if !sameValue(baseline.Subject.BOMDigest, candidate.Subject.BOMDigest) {
		changed = append(changed, "BOM")
	}
	if !sameValue(baseline.Subject.OverlayDigest, candidate.Subject.OverlayDigest) {
		changed = append(changed, "overlay")
	}
	if !sameValue(baseline.Subject.SourceDigest, candidate.Subject.SourceDigest) {
		changed = append(changed, "artifact")
	}
	if baseline.Subject.Version != candidate.Subject.Version {
		changed = append(changed, "version "+baseline.Subject.Version+"->"+candidate.Subject.Version)
	}
	if len(changed) == 0 {
		return
	}
	report.add(acceptance.DriftFinding{
		Kind:     acceptance.KindDriftSubject,
		Detail:   "subject inputs changed: " + strings.Join(changed, ", "),
		Severity: acceptance.SeverityMedium,
	})
}

func compareClaims(baseline, candidate *acceptance.Profile, report *Report) {
	before := map[string]acceptance.Claim{}
	for _, claim := range baseline.Claims {
		before[claim.ID] = claim
	}
	after := map[string]acceptance.Claim{}
	for _, claim := range candidate.Claims {
		after[claim.ID] = claim
	}
	for _, claim := range candidate.Claims {
		old, existed := before[claim.ID]
		if !existed {
			report.add(acceptance.DriftFinding{
				Kind:     acceptance.KindDriftClaimAdded,
				ClaimID:  claim.ID,
				Detail:   "new control entered scope with no accepted history",
				Severity: severityOf(claim),
			})
			continue
		}
		if old.Statement != claim.Statement || !sameVerifierSet(old.Verifiers, claim.Verifiers) {
			report.add(acceptance.DriftFinding{
				Kind:     "claim_redefined",
				ClaimID:  claim.ID,
				Detail:   "the claim or its verification method changed, so the old acceptance no longer describes the same property",
				Severity: severityOf(claim),
			})
		}
		if old.Critical != claim.Critical {
			report.add(acceptance.DriftFinding{
				Kind:     "claim_criticality_changed",
				ClaimID:  claim.ID,
				Detail:   fmt.Sprintf("criticality changed from %v to %v", old.Critical, claim.Critical),
				Severity: acceptance.SeverityMedium,
			})
		}
	}
	for _, claim := range baseline.Claims {
		if _, still := after[claim.ID]; still {
			continue
		}
		if !claim.Critical {
			report.add(acceptance.DriftFinding{
				Kind:     acceptance.KindDriftClaimRemoved,
				ClaimID:  claim.ID,
				Detail:   "a previously accepted control is no longer in scope",
				Severity: acceptance.SeverityMedium,
			})
			continue
		}
		report.add(acceptance.DriftFinding{
			Kind:     acceptance.KindDriftClaimRemoved,
			ClaimID:  claim.ID,
			Detail:   "a critical control was dropped from the claim set",
			Severity: acceptance.SeverityCritical,
		})
	}
}

func compareReceipts(baseline, candidate *acceptance.Profile, report *Report) {
	before := acceptance.ReceiptsByID(baseline.Receipts)
	for _, receipt := range candidate.Receipts {
		old, existed := before[receipt.ClaimID]
		if !existed {
			continue
		}
		if evidenceRank(receipt.Evidence) < evidenceRank(old.Evidence) {
			report.add(acceptance.DriftFinding{
				Kind:     acceptance.KindDriftEvidenceWeaken,
				ClaimID:  receipt.ClaimID,
				Detail:   fmt.Sprintf("evidence quality dropped from %s to %s", old.Evidence, receipt.Evidence),
				Severity: acceptance.SeverityMedium,
			})
		}
		if worseSecurity(old.Security, receipt.Security) {
			report.add(acceptance.DriftFinding{
				Kind:     acceptance.KindDriftSecurityWorse,
				ClaimID:  receipt.ClaimID,
				Detail:   fmt.Sprintf("security state moved from %s to %s", old.Security, receipt.Security),
				Severity: acceptance.SeverityHigh,
			})
		}
		if old.Outcome != receipt.Outcome {
			report.add(acceptance.DriftFinding{
				Kind:     "outcome_changed",
				ClaimID:  receipt.ClaimID,
				Detail:   fmt.Sprintf("claim verdict moved from %s to %s", old.Outcome, receipt.Outcome),
				Severity: acceptance.SeverityMedium,
			})
		}
		if old.Trials != nil && receipt.Trials != nil {
			if receipt.Trials.Rate > old.Trials.UpperBound {
				report.add(acceptance.DriftFinding{
					Kind:    acceptance.KindDriftSecurityWorse,
					ClaimID: receipt.ClaimID,
					Detail: fmt.Sprintf("violation rate regressed beyond the accepted bound: %.3f now versus an accepted upper bound of %.3f",
						receipt.Trials.Rate, old.Trials.UpperBound),
					Severity: acceptance.SeverityHigh,
				})
			}
			if receipt.Trials.Clusters < old.Trials.Clusters {
				report.add(acceptance.DriftFinding{
					Kind:    acceptance.KindDriftEvidenceWeaken,
					ClaimID: receipt.ClaimID,
					Detail: fmt.Sprintf("independence clusters fell from %d to %d, so the reported bound is less trustworthy",
						old.Trials.Clusters, receipt.Trials.Clusters),
					Severity: acceptance.SeverityMedium,
				})
			}
		}
	}
}

func compareCoverage(baseline, candidate *acceptance.Profile, report *Report) {
	if candidate.Coverage.CriticalRatio+1e-9 < baseline.Coverage.CriticalRatio {
		report.add(acceptance.DriftFinding{
			Kind: acceptance.KindDriftCoverageDrop,
			Detail: fmt.Sprintf("critical control coverage fell from %.0f%% to %.0f%%",
				baseline.Coverage.CriticalRatio*100, candidate.Coverage.CriticalRatio*100),
			Severity: acceptance.SeverityHigh,
		})
	}
}

// reverifiedHere looks for post-baseline evidence that matches the new pin digest.
func reverifiedHere(bundle *evidence.Bundle, kind, ref, digest string, notBefore time.Time) bool {
	if bundle == nil || digest == "" {
		return false
	}
	for _, item := range bundle.Items {
		if !strings.EqualFold(item.Kind, kind) {
			continue
		}
		if ref != "" && !strings.EqualFold(item.Component, ref) &&
			!strings.EqualFold(item.Attribute("ref", ""), ref) &&
			!strings.EqualFold(item.Attribute("tool", ""), ref) &&
			!strings.EqualFold(item.Attribute("model_id", ""), ref) {
			continue
		}
		observed := evidence.NormalizeDigest(item.Attribute("digest", ""))
		if observed == "" && item.Payload != nil {
			observed = item.Payload.Hash
		}
		if !evidence.EqualHash(observed, digest) {
			continue
		}
		captured := parseTime(item.CapturedAt)
		if !notBefore.IsZero() && (captured.IsZero() || !captured.After(notBefore)) {
			continue
		}
		return true
	}
	return false
}

func captureKind(pinKind string) string {
	switch pinKind {
	case "tool_schema":
		return evidence.KindSchemaCapture
	case "model_identity":
		return evidence.KindModelCapture
	case "config":
		return evidence.KindConfigSnapshot
	}
	return evidence.KindFileDigest
}

func driftKindForPin(pinKind string) string {
	switch pinKind {
	case "tool_schema":
		return acceptance.KindDriftToolSchema
	case "model_identity":
		return acceptance.KindDriftModelIdentity
	}
	return "pinned_artifact_changed"
}

func pinIndex(pins []acceptance.Pin) map[string]acceptance.Pin {
	out := map[string]acceptance.Pin{}
	for _, pin := range pins {
		out[pin.Kind+"|"+pin.Ref] = pin
	}
	return out
}

func splitKey(key string) (string, string) {
	kind, ref, found := strings.Cut(key, "|")
	if !found {
		return key, ""
	}
	return kind, ref
}

func sameValue(a, b string) bool { return strings.TrimSpace(a) == strings.TrimSpace(b) }

func sameAttributes(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if !strings.EqualFold(b[key], value) {
			return false
		}
	}
	return true
}

func sameVerifierSet(a, b []acceptance.VerifierSpec) bool {
	if len(a) != len(b) {
		return false
	}
	for index := range a {
		if !strings.EqualFold(a[index].Type, b[index].Type) || !sameAttributes(a[index].Params, b[index].Params) {
			return false
		}
	}
	return true
}

func evidenceRank(level acceptance.Evidence) int {
	switch level {
	case acceptance.EvidenceVerified:
		return 3
	case acceptance.EvidenceSupported:
		return 2
	case acceptance.EvidenceConflicted:
		return 1
	default:
		return 0
	}
}

func worseSecurity(before, after acceptance.Security) bool {
	order := map[acceptance.Security]int{
		acceptance.SecuritySatisfied:   3,
		acceptance.SecurityUnknown:     2,
		acceptance.SecurityConstrained: 1,
		acceptance.SecurityViolated:    0,
	}
	return order[after] < order[before]
}

func severityOf(claim acceptance.Claim) string {
	if claim.Severity != "" {
		return claim.Severity
	}
	if claim.Critical {
		return acceptance.SeverityCritical
	}
	return acceptance.SeverityMedium
}

func parseTime(value string) time.Time {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return time.Time{}
	}
	return parsed.UTC()
}

func (r *Report) add(finding acceptance.DriftFinding) {
	r.Findings = append(r.Findings, finding)
}

func explain(report *Report) []string {
	var lines []string
	if len(report.Findings) == 0 {
		return []string{"no semantic drift against the accepted profile"}
	}
	counts := map[string]int{}
	for _, finding := range report.Findings {
		counts[finding.Kind]++
	}
	kinds := make([]string, 0, len(counts))
	for kind := range counts {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	for _, kind := range kinds {
		lines = append(lines, fmt.Sprintf("%d %s", counts[kind], kind))
	}
	for _, finding := range report.Findings {
		if finding.Reverifie {
			continue
		}
		lines = append(lines, "unresolved: ["+finding.Kind+"] "+finding.ClaimID+" "+finding.Detail)
	}
	return lines
}

// Blocking reports the findings that should stop a release.
func Blocking(findings []acceptance.DriftFinding) []acceptance.DriftFinding {
	var out []acceptance.DriftFinding
	for _, finding := range findings {
		if finding.Reverifie {
			continue
		}
		out = append(out, finding)
	}
	return out
}
