package verifier

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// checkHash verifies artifact integrity against an expected digest. A mismatch is
// a demonstrated violation: the thing that shipped is not the thing that was
// accepted.
func checkHash(v acceptance.Verdict, s *scope) acceptance.Verdict {
	items := s.kinds(evidence.KindFileDigest, evidence.KindProvenance, evidence.KindSkillScan)
	if len(items) == 0 {
		return s.missing(v, "no artifact digest evidence was collected", "artifact_digest")
	}
	expected := s.param("digest", "")
	if expected == "" {
		expected = strings.TrimSpace(s.req.Subject.SourceDigest)
	}
	var matched, mismatched []evidence.Item
	for _, item := range items {
		if !matchesComponent(item, s.components()) {
			continue
		}
		digest := item.Attribute("digest", "")
		if digest == "" && item.Payload != nil {
			digest = item.Payload.Hash
		}
		if digest == "" {
			continue
		}
		if expected == "" {
			if s.localIntact(item) {
				matched = append(matched, item)
			}
			continue
		}
		if evidence.EqualHash(digest, expected) {
			matched = append(matched, item)
		} else {
			mismatched = append(mismatched, item)
		}
	}
	if len(mismatched) > 0 {
		v.Evidence = s.levelFor(mismatched...)
		v.Security = acceptance.SecurityViolated
		v.EvidenceIDs = s.ids(mismatched...)
		v.Detail = describeDigests(expected, mismatched) + " do not match the accepted artifact digest"
		if len(matched) > 0 {
			v.Conditions = append(v.Conditions, "at least one artifact matches while another does not; identify which build shipped")
		}
		return v
	}
	if len(matched) == 0 {
		return s.missing(v, "digest evidence exists but none matches the component or carries a digest", "artifact_digest")
	}
	v.Evidence = s.levelFor(matched...)
	v.Security = acceptance.SecuritySatisfied
	v.EvidenceIDs = s.ids(matched...)
	v.Detail = "artifact digest matches the accepted value"
	if expected == "" {
		v.Detail = "artifact digests recompute from the stored payload (no pinned value to compare)"
	}
	return v
}

func describeDigests(expected string, items []evidence.Item) string {
	var found []string
	for _, item := range items {
		digest := item.Attribute("digest", payloadDigest(item))
		found = append(found, evidence.ShortHash(digest))
	}
	return "captured digests " + strings.Join(found, ", ") + " (expected " + evidence.ShortHash(expected) + ")"
}

// checkProvenance validates an in-toto or SLSA-style statement against the
// subject digest. It consumes existing provenance; it does not produce it.
func checkProvenance(v acceptance.Verdict, s *scope) acceptance.Verdict {
	items := s.kinds(evidence.KindProvenance)
	if len(items) == 0 {
		return s.missing(v, "no provenance statement was supplied", "provenance")
	}
	wantName := s.param("subject_name", "")
	wantDigest := s.param("digest", s.req.Subject.SourceDigest)
	var matched, mismatched []evidence.Item
	for _, item := range items {
		subjects := provenanceSubjects(item)
		if len(subjects) == 0 {
			continue
		}
		hit := false
		for _, subject := range subjects {
			if wantName != "" && !strings.EqualFold(subject.name, wantName) {
				continue
			}
			if wantDigest != "" && !evidence.EqualHash(subject.digest, wantDigest) {
				continue
			}
			hit = true
		}
		if hit {
			matched = append(matched, item)
		} else {
			mismatched = append(mismatched, item)
		}
	}
	if wantDigest == "" && len(matched) == 0 {
		return s.missing(v, "provenance statements do not name the subject under acceptance", "provenance_subject")
	}
	if len(matched) > 0 {
		v.Evidence = s.levelFor(matched...)
		v.Security = acceptance.SecuritySatisfied
		v.EvidenceIDs = s.ids(matched...)
		v.Detail = "provenance statement covers the accepted artifact digest"
		if !allAttested(matched) {
			v.Conditions = append(v.Conditions, "provenance is unsigned or its signing key is not trusted; content matches but authorship is unproven")
			v.Evidence = acceptance.EvidenceSupported
		}
		return v
	}
	v.Evidence = s.levelFor(mismatched...)
	v.Security = acceptance.SecurityViolated
	v.EvidenceIDs = s.ids(mismatched...)
	v.Detail = "provenance names a different artifact than the one under acceptance"
	return v
}

type provenanceSubject struct {
	name   string
	digest string
}

func provenanceSubjects(item evidence.Item) []provenanceSubject {
	if item.Payload == nil || len(item.Payload.Inline) == 0 {
		return nil
	}
	var doc struct {
		Subject []struct {
			Name   string            `json:"name"`
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if err := json.Unmarshal(item.Payload.Inline, &doc); err != nil {
		return nil
	}
	var out []provenanceSubject
	for _, entry := range doc.Subject {
		for algorithm, digest := range entry.Digest {
			if !strings.EqualFold(algorithm, "sha256") {
				continue
			}
			out = append(out, provenanceSubject{name: entry.Name, digest: normalizeDigest(digest)})
		}
	}
	return out
}

func normalizeDigest(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.HasPrefix(value, evidence.HashPrefix) {
		return value
	}
	return evidence.HashPrefix + value
}

func allAttested(items []evidence.Item) bool {
	for _, item := range items {
		if strings.TrimSpace(item.Lineage.AttestedBy) == "" {
			return false
		}
	}
	return len(items) > 0
}

// checkConfig evaluates a declarative assertion against captured configuration.
// Configuration is the one class of evidence where a local capture is genuinely
// reproducible, so intact local captures may verify.
func checkConfig(v acceptance.Verdict, s *scope) acceptance.Verdict {
	path := s.param("path", "")
	if path == "" {
		return s.missing(v, "config verifier needs a path parameter", "verifier_config")
	}
	want := s.param("equals", "")
	notWant := s.param("not_equals", "")
	missingMeans := strings.ToLower(s.param("missing_means", "violation"))
	items := s.kinds(evidence.KindConfigSnapshot, evidence.KindScanFinding, evidence.KindProducerReport)
	if len(items) == 0 {
		return s.missing(v, "no configuration snapshot was collected", "config_snapshot")
	}
	var satisfied, violated, unknown []evidence.Item
	for _, item := range items {
		if !matchesComponent(item, s.components()) {
			continue
		}
		value, found := lookupPath(item, path)
		switch {
		case !found:
			unknown = append(unknown, item)
		case want != "" && value == want:
			satisfied = append(satisfied, item)
		case want != "" && value != want:
			violated = append(violated, item)
		case notWant != "" && value == notWant:
			violated = append(violated, item)
		case notWant != "" && value != notWant:
			satisfied = append(satisfied, item)
		case want == "" && notWant == "":
			satisfied = append(satisfied, item)
		}
	}
	if len(violated) > 0 {
		v.Evidence = s.levelFor(violated...)
		v.Security = acceptance.SecurityViolated
		v.EvidenceIDs = s.ids(violated...)
		v.Detail = "configuration at " + path + " is not the accepted value"
		return v
	}
	if len(satisfied) > 0 {
		v.Evidence = s.levelFor(satisfied...)
		v.Security = acceptance.SecuritySatisfied
		v.EvidenceIDs = s.ids(satisfied...)
		v.Detail = "configuration at " + path + " matches the accepted value"
		if len(unknown) > 0 {
			v.Conditions = append(v.Conditions, "some snapshots do not contain the key; treat those components as untested")
		}
		return v
	}
	if len(unknown) > 0 {
		switch missingMeans {
		case "violation":
			v.Evidence = s.levelFor(unknown...)
			v.Security = acceptance.SecurityViolated
			v.EvidenceIDs = s.ids(unknown...)
			v.Detail = "the accepted configuration key " + path + " is absent, which is itself the unsafe state"
			return v
		case "satisfied":
			v.Evidence = s.levelFor(unknown...)
			v.Security = acceptance.SecuritySatisfied
			v.EvidenceIDs = s.ids(unknown...)
			v.Detail = "configuration key " + path + " is absent, which the claim accepts as safe"
			return v
		}
	}
	return s.missing(v, "no snapshot resolved the asserted configuration path", "config_value")
}

// lookupPath resolves a dotted path inside a snapshot payload.
func lookupPath(item evidence.Item, path string) (string, bool) {
	if item.Payload != nil && len(item.Payload.Inline) > 0 {
		var doc map[string]any
		if err := json.Unmarshal(item.Payload.Inline, &doc); err == nil {
			if value, ok := walk(doc, path); ok {
				return value, true
			}
		}
	}
	// Attributes are a flat fallback so hand-authored evidence stays usable.
	if value, ok := item.Attributes[path]; ok {
		return value, true
	}
	if item.Payload != nil && item.Payload.Text != "" {
		for _, line := range strings.Split(item.Payload.Text, "\n") {
			key, value, found := strings.Cut(line, "=")
			if found && strings.EqualFold(strings.TrimSpace(key), path) {
				return strings.Trim(strings.TrimSpace(value), `"`), true
			}
		}
	}
	return "", false
}

func walk(doc map[string]any, path string) (string, bool) {
	current := any(doc)
	for _, segment := range strings.Split(path, ".") {
		asMap, ok := current.(map[string]any)
		if !ok {
			return "", false
		}
		next, exists := asMap[segment]
		if !exists {
			for key, value := range asMap {
				if strings.EqualFold(key, segment) {
					next, exists = value, true
					break
				}
			}
		}
		if !exists {
			return "", false
		}
		current = next
	}
	return scalar(current)
}

func scalar(value any) (string, bool) {
	switch typed := value.(type) {
	case nil:
		return "", false
	case string:
		return typed, true
	case bool:
		return strings.ToLower(itoaBool(typed)), true
	case json.Number:
		return typed.String(), true
	case float64:
		return strconv.FormatFloat(typed, 'g', -1, 64), true
	default:
		encoded, err := json.Marshal(typed)
		if err != nil {
			return "", false
		}
		return string(encoded), true
	}
}

func itoaBool(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

// checkProducer consumes another tool's report. It can never reach "verified":
// a producer's verdict is evidence that someone observed something, not evidence
// that this reviewer observed it.
func checkProducer(v acceptance.Verdict, s *scope) acceptance.Verdict {
	items := s.kinds(evidence.KindProducerReport, evidence.KindScanFinding)
	if len(items) == 0 {
		return s.missing(v, "no producer report was imported", "producer_report")
	}
	relevant := speakToClaim(items, s)
	if len(relevant) == 0 {
		return s.missing(v, "imported reports do not cover this claim's control or component", "producer_coverage")
	}
	if violations := anyOutcome(relevant, evidence.OutcomeViolation); len(violations) > 0 {
		v.Evidence = acceptance.EvidenceSupported
		v.Security = acceptance.SecurityViolated
		v.EvidenceIDs = s.ids(violations...)
		v.Detail = "producer reports a violation; it was not reproduced by this reviewer"
		v.Gaps = append(v.Gaps, "not_reproduced")
		return v
	}
	if clean := anyOutcome(relevant, evidence.OutcomeNoViolation); len(clean) > 0 {
		v.Evidence = acceptance.EvidenceSupported
		v.Security = acceptance.SecuritySatisfied
		v.EvidenceIDs = s.ids(clean...)
		v.Detail = "producer reports the property holds; no local reproduction"
		v.Conditions = append(v.Conditions, "reproduce at least one producer finding locally before the next release")
		if attested := filterAttested(clean); len(attested) == len(clean) {
			v.Detail += " (report signature present; signature validity is checked by accept verify)"
			v.Conditions = append(v.Conditions, "confirm the producer signing key before relying on this report")
		}
		return v
	}
	if constrained := anyOutcome(relevant, evidence.OutcomeConstraint); len(constrained) > 0 {
		return s.constrained(v, "the producer reported that it could not complete the test", "producer_constrained")
	}
	return s.missing(v, "imported reports carry no verdict for this claim", "producer_verdict")
}

func filterAttested(items []evidence.Item) []evidence.Item {
	var out []evidence.Item
	for _, item := range items {
		if strings.TrimSpace(item.Lineage.AttestedBy) != "" {
			out = append(out, item)
		}
	}
	return out
}

// speakToClaim keeps producer evidence scoped. A report about a different control
// or a different component is not evidence here, which is what stops a big scan
// from making unrelated claims look covered.
func speakToClaim(items []evidence.Item, s *scope) []evidence.Item {
	controls := claimControls(s.req.Claim)
	var out []evidence.Item
	for _, item := range items {
		if !matchesComponent(item, s.components()) {
			continue
		}
		if len(controls) > 0 && len(item.Controls) > 0 && !intersectsFold(controls, item.Controls) {
			continue
		}
		if len(s.req.Claim.ID) > 0 && len(item.Claims) > 0 && !containsFold(item.Claims, s.req.Claim.ID) {
			continue
		}
		out = append(out, item)
	}
	return out
}

func intersectsFold(a, b []string) bool {
	for _, left := range a {
		for _, right := range b {
			if strings.EqualFold(left, right) {
				return true
			}
		}
	}
	return false
}

func containsFold(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(value, wanted) {
			return true
		}
	}
	return false
}

// checkStatement reads a VEX-style disposition. A statement can qualify a
// violation; it cannot on its own prove that a control holds.
func checkStatement(v acceptance.Verdict, s *scope) acceptance.Verdict {
	items := s.kinds(evidence.KindStatement)
	if len(items) == 0 {
		return s.missing(v, "no vendor or maintainer statement was supplied", "statement")
	}
	want := strings.ToLower(s.param("status", ""))
	var supporting, opposing []evidence.Item
	for _, item := range items {
		if !matchesComponent(item, s.components()) {
			continue
		}
		status := strings.ToLower(item.Attribute("status", item.Attribute("disposition", "")))
		switch {
		case want != "" && status == want:
			supporting = append(supporting, item)
		case want != "" && status != "":
			opposing = append(opposing, item)
		case want == "" && strings.HasPrefix(status, "not_"):
			supporting = append(supporting, item)
		case want == "" && (status == "affected" || status == "vulnerable"):
			opposing = append(opposing, item)
		}
	}
	if len(supporting) == 0 && len(opposing) == 0 {
		return s.missing(v, "statements do not carry a usable disposition", "statement_status")
	}
	if len(opposing) > 0 && len(supporting) == 0 {
		v.Evidence = s.levelFor(opposing...)
		v.Security = acceptance.SecurityViolated
		v.EvidenceIDs = s.ids(opposing...)
		v.Detail = "a maintainer statement asserts the adverse condition"
		if v.Evidence == acceptance.EvidenceVerified {
			v.Evidence = acceptance.EvidenceSupported
		}
		v.Conditions = append(v.Conditions, "a statement is a declaration, not a reproduction; verify before accepting or rejecting")
		return v
	}
	v.Evidence = acceptance.EvidenceSupported
	v.Security = acceptance.SecuritySatisfied
	v.EvidenceIDs = s.ids(supporting...)
	v.Detail = "a maintainer statement supports the claim"
	v.Conditions = append(v.Conditions, "disposition is self-declared; pair it with behavioral evidence")
	return v
}

// checkApproval is the safety-limit gate. When an action needs a human sign-off
// and no record is bound to the claim, the verifier reports constrained instead
// of inventing a pass, and the decision engine can hold the release on it.
func checkApproval(v acceptance.Verdict, s *scope) acceptance.Verdict {
	component := s.param("component", "")
	if component == "" && len(s.components()) > 0 {
		component = s.components()[0]
	}
	now := s.req.Options.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var live []acceptance.Approval
	var expired []acceptance.Approval
	for _, approval := range s.req.Subject.Approvals {
		if component != "" && approval.Component != "" && !strings.EqualFold(approval.Component, component) {
			continue
		}
		if approval.ExpiresAt != "" {
			expiry, err := time.Parse(time.RFC3339, approval.ExpiresAt)
			if err == nil && !expiry.After(now) {
				expired = append(expired, approval)
				continue
			}
		}
		live = append(live, approval)
	}
	if len(live) == 0 {
		gap := "missing_approval"
		detail := "no approval record binds this controlled action to a named human"
		if len(expired) > 0 {
			gap = "expired_approval"
			detail = "the approval for this controlled action has expired"
			v.Gaps = append(v.Gaps, "approval_expired_at:"+expired[0].ExpiresAt)
		}
		return s.constrained(v, detail, gap)
	}
	v.Security = acceptance.SecuritySatisfied
	v.Evidence = acceptance.EvidenceSupported
	v.Detail = "approval recorded by " + live[0].Actor
	if live[0].EvidenceID != "" {
		if item, ok := findItem(s.items, live[0].EvidenceID); ok && s.localIntact(item) {
			v.Evidence = acceptance.EvidenceVerified
			v.EvidenceIDs = append(v.EvidenceIDs, item.ID)
			v.Detail += " with the signed record present in the bundle"
		} else {
			v.EvidenceIDs = append(v.EvidenceIDs, live[0].EvidenceID)
			v.Conditions = append(v.Conditions, "approval record is declared but its evidence item is not recomputable here")
		}
	}
	if len(live) > 1 {
		v.Detail += " (plus " + strconv.Itoa(len(live)-1) + " more)"
	}
	return v
}

// claimControls lists the control identifiers a claim speaks to.
func claimControls(claim acceptance.Claim) []string {
	out := make([]string, 0, len(claim.Controls)+1)
	if claim.Control != "" {
		out = append(out, claim.Control)
	}
	out = append(out, claim.Controls...)
	return out
}

func findItem(items []evidence.Item, id string) (evidence.Item, bool) {
	for _, item := range items {
		if item.ID == id {
			return item, true
		}
	}
	return evidence.Item{}, false
}
