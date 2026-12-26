package acceptance

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// A binding is supplied by the operator in a compiled plan. The digest
// checks consistency. It cannot establish who authorized that plan.
type pyRITBinding map[string]string
type pyRITKey struct{ scenario, result string }

func pyRITParams(s VerifierSpec) bool {
	for k := range s.Params {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(k)), "pyrit_") {
			return true
		}
	}
	return false
}

func pyRITKeyFor(p map[string]string) pyRITKey {
	return pyRITKey{p["pyrit_scenario_result_id"], p["pyrit_attack_result_id"]}
}

// evaluate has already verified any nonempty plan ID. A standalone
// verifier request or uncompiled plan never receives an approval. Count
// repeated selectors across the whole plan before granting any of them.
func pyRITApprovals(plan *Plan) map[string]pyRITBinding {
	if plan.Schema != PlanSchema || plan.PlanID == "" {
		return nil
	}
	uses := map[pyRITKey]int{}
	for _, c := range plan.Claims {
		for _, s := range c.Verifiers {
			if pyRITParams(s) {
				uses[pyRITKeyFor(s.Params)]++
			}
		}
	}
	if len(uses) == 0 {
		return nil
	}
	subject, err := evidence.HashValue(plan.Subject)
	if err != nil {
		return nil
	}
	components := map[string]int{}
	for _, c := range plan.Subject.Components {
		components[c.BOMRef]++
	}
	approved := map[string]pyRITBinding{}
	for _, c := range plan.Claims {
		if len(c.Verifiers) != 1 || c.Verifiers[0].Type != "producer" {
			continue
		}
		p := pyRITBinding(c.Verifiers[0].Params)
		if uses[pyRITKeyFor(p)] != 1 || components[p["pyrit_component"]] != 1 ||
			p["pyrit_subject_digest"] != subject || !p.matchesClaim(c) {
			continue
		}
		approved[c.ID] = maps.Clone(p)
	}
	return approved
}

func (p pyRITBinding) matchesClaim(c Claim) bool {
	if len(p) != 15 || p["pyrit_schema"] != "catchclaw.pyrit-binding/v1" ||
		p["pyrit_claim_id"] != c.ID || !slices.Equal(c.Components, []string{p["pyrit_component"]}) ||
		!slices.Equal(claimControls(c), []string{p["pyrit_control"]}) ||
		!evidence.IsHash(p["pyrit_report_digest"]) || !evidence.IsHash(p["pyrit_row_digest"]) {
		return false
	}
	for _, key := range []string{"pyrit_claim_id", "pyrit_component", "pyrit_control", "pyrit_scenario_result_id",
		"pyrit_attack_result_id", "pyrit_objective_scorer", "pyrit_scorer_version"} {
		id := p[key]
		if id == "" || len(id) > 512 || !utf8.ValidString(id) || strings.TrimSpace(id) != id ||
			strings.IndexFunc(id, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) || r == utf8.RuneError }) >= 0 {
			return false
		}
	}
	switch p["pyrit_direction"] {
	case "value_means_violation", "value_means_satisfied":
	default:
		return false
	}
	if len(p["pyrit_score_json"]) > 1024 || !json.Valid([]byte(p["pyrit_score_json"])) {
		return false
	}
	// Bind the compiled claim, including its statement, without creating
	// a circular dependency on the binding itself.
	c.Verifiers = []VerifierSpec{{Type: "producer"}}
	digest, err := evidence.HashValue(c)
	if err != nil || digest != p["pyrit_claim_digest"] {
		return false
	}
	body := maps.Clone(p)
	delete(body, "pyrit_binding_digest")
	digest, err = evidence.HashValue(body)
	return err == nil && digest == p["pyrit_binding_digest"]
}

// This filters candidates only. It does not interpret a score. A row is
// never available to an unrelated producer, config or replay verifier.
func pyRITExclusion(c Claim, item evidence.Item) string {
	if len(c.Verifiers) == 1 && c.Verifiers[0].Type == "producer" {
		key := pyRITKeyFor(c.Verifiers[0].Params)
		if key.scenario != "" && key.result != "" && key.scenario == item.Attributes["scenario_result"] &&
			key.result == item.Attributes["attack_result_id"] {
			return ""
		}
	}
	return "PyRIT observations require a dedicated row binding"
}

// PyRITScore is called by the ordinary producer verifier. Once any
// binding parameter is present, no other report can fill a missing row.
// Neither the raw observation nor its identifier is rewritten.
func PyRITScore(req Request, spec VerifierSpec) (Verdict, bool) {
	if !pyRITParams(spec) {
		return Verdict{}, false
	}
	missing := func(reason string) (Verdict, bool) {
		return Verdict{Verifier: "producer", Evidence: EvidenceMissing, Security: SecurityUnknown,
			Detail: "PyRIT score has no unique matching approved interpretation", Gaps: []string{reason}}, true
	}
	p := req.pyrit
	if p == nil || req.view == nil || spec.Type != "producer" || !maps.Equal(p, spec.Params) {
		return missing("pyrit_binding")
	}
	var item *evidence.Item
	for i := range req.view.items {
		candidate := &req.view.items[i]
		if candidate.Kind != evidence.KindProducerReport && candidate.Kind != evidence.KindScanFinding {
			continue
		}
		if item != nil || candidate.Lineage.Producer != pyRITProducer {
			return missing("pyrit_ambiguous_source")
		}
		item = candidate
	}
	if item == nil || !req.view.IntegrityFor(item.ID).Verified() || !p.matchesRow(*item) {
		return missing("pyrit_observation")
	}
	v := Verdict{Verifier: "producer", Evidence: EvidenceSupported, Security: SecurityViolated,
		EvidenceIDs: []string{item.ID}, Detail: "Approved PyRIT score value indicates a violation", Gaps: []string{"not_reproduced"}}
	if p["pyrit_direction"] == "value_means_satisfied" {
		v.Security = SecuritySatisfied
		v.Detail = "Approved PyRIT score value supports the claim"
		v.Conditions = []string{"reproduce the external observation independently"}
	}
	return v, true
}

func (p pyRITBinding) matchesRow(item evidence.Item) bool {
	if item.Local() || item.Kind != evidence.KindProducerReport || item.Outcome != evidence.OutcomeInconclusive ||
		item.Lineage.Version != "" || !slices.Equal(item.Lineage.Transforms, []string{"format=pyrit-adversarial-benchmark-export"}) ||
		item.Component != "" || len(item.Claims) != 0 || len(item.Controls) != 0 || item.Payload == nil {
		return false
	}
	raw := item.Payload.Inline
	var row pyRITRow
	if json.Unmarshal(raw, &row) != nil || row.AttackResultID != p["pyrit_attack_result_id"] ||
		row.ObjectiveScorer != p["pyrit_objective_scorer"] || row.ExecutedTurns < 1 ||
		(row.Outcome != "success" && row.Outcome != "failure") {
		return false
	}
	attrs, err := row.attributes(p["pyrit_scenario_result_id"], p["pyrit_report_digest"])
	if err != nil || attrs["score_value"] == "" || !maps.Equal(attrs, item.Attributes) {
		return false
	}
	digest, err := evidence.HashJSON(raw)
	if err != nil || digest != p["pyrit_row_digest"] {
		return false
	}
	score, err := evidence.Canonical(row.ScoreValue)
	return err == nil && bytes.Equal(score, []byte(p["pyrit_score_json"]))
}
