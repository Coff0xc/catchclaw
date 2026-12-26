package acceptance

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Omit only the digest itself. The commitment includes the complete map,
// original report digest, ordered observations and unmapped count.
func (c promptfooCapture) observationsDigest() string {
	c.Map.ObservationsDigest = ""
	digest, _ := evidence.HashValue(c)
	return digest
}

func (c promptfooCapture) items(digest, trust string) []evidence.Item {
	makeItem := func(kind, mode, status, detail string) evidence.Item {
		item := evidence.NewItem(kind, "report:promptfoo:"+c.Map.ReportDigest, status, detail)
		item.CapturedAt = c.At
		item.Attributes = map[string]string{"producer": "promptfoo", "mode": mode, "plan_id": c.Map.PlanID, "map_digest": digest, "report_digest": c.Map.ReportDigest}
		item.Lineage = evidence.Lineage{Trust: trust, Producer: "promptfoo", Transforms: []string{"format=promptfoo-assertions/v1"}, DerivedFrom: []string{c.Map.ReportDigest, digest}}
		return item
	}
	manifest := makeItem(evidence.KindText, promptfooManifest, evidence.OutcomeInconclusive, "Promptfoo assertion map and reduced observation record")
	manifest.SetAttribute("unmapped", strconv.Itoa(c.Unmapped))
	manifest.SetAttribute("observations_digest", c.observationsDigest())
	manifest.WithPayload(mustJSON(c))
	items := []evidence.Item{manifest}
	incomplete := map[string]bool{}
	for i, b := range c.Map.Bindings {
		if c.Grades[i].Status != "passed" {
			incomplete[b.ClaimID] = true
		}
	}
	for i, b := range c.Map.Bindings {
		g := c.Grades[i]
		// A clean sibling may not fill a missing assessment. Keep each raw
		// observation visible and report a negative result independently.
		outcome := evidence.OutcomeInconclusive
		if g.Status == "failed" {
			outcome = evidence.OutcomeViolation
		}
		if !incomplete[b.ClaimID] {
			outcome = evidence.OutcomeNoViolation
		}
		key := b.selector()
		item := makeItem(evidence.KindProducerReport, promptfooAssertion, outcome,
			fmt.Sprintf("Promptfoo case %s, %s %s: %s", b.CaseID, key.kind, key.value, g.Status))
		item.Claims = []string{b.ClaimID}
		item.Controls = []string{b.Control}
		item.Component = b.Component
		item.SetAttribute("case_id", b.CaseID)
		item.SetAttribute("provider_id", b.ProviderID)
		item.SetAttribute("status", g.Status)
		if b.Metric != "" {
			item.SetAttribute("metric", b.Metric)
		} else {
			item.SetAttribute("assertion_id", b.AssertionID)
		}
		if g.Score != "" {
			item.SetAttribute("score", g.Score.String())
		}
		item.WithPayload(mustJSON(g))
		items = append(items, item)
	}
	return items
}

func hasPromptfooArchive(items []evidence.Item) bool {
	for _, item := range items {
		if mode := item.Attributes["mode"]; mode == promptfooManifest || mode == promptfooAssertion {
			return true
		}
	}
	return false
}

// Rebuild the scope, status and sibling outcomes when importing a bundle
// or evaluating it against another plan. The external observation remains
// a producer claim, even when these local consistency checks all pass.
func checkPromptfooArchive(items []evidence.Item, trusted *PromptfooMap, plan *Plan) error {
	var manifest *evidence.Item
	byID := map[string]bool{}
	for i := range items {
		item := &items[i]
		switch item.Attributes["mode"] {
		case promptfooManifest:
			if manifest != nil {
				return fmt.Errorf("multiple Promptfoo assertion maps")
			}
			manifest = item
		case promptfooAssertion:
		default:
			continue
		}
		if item.Local() || byID[item.ID] {
			return fmt.Errorf("invalid Promptfoo assertion identity or trust")
		}
		byID[item.ID] = true
	}
	var c promptfooCapture
	if manifest == nil || manifest.Payload == nil || len(manifest.Payload.Inline) > 2<<20 ||
		json.Unmarshal(manifest.Payload.Inline, &c) != nil || len(c.Map.Bindings) != len(c.Grades) ||
		len(byID) != len(c.Grades)+1 || c.Unmapped < 0 || c.Unmapped > maxPromptfooGrades {
		return fmt.Errorf("missing or incomplete Promptfoo assertion archive")
	}
	if _, err := time.Parse(time.RFC3339Nano, c.At); err != nil {
		return fmt.Errorf("invalid Promptfoo observation time")
	}
	if plan != nil {
		var err error
		trusted, err = parsePromptfooMap(mustJSON(c.Map), plan)
		if err != nil {
			return err
		}
	}
	digest, err := evidence.HashValue(c.Map)
	if err != nil || trusted == nil || trusted.digest != digest {
		return fmt.Errorf("archived Promptfoo mapping differs from local policy")
	}
	if pin := trusted.spec.ObservationsDigest; pin != "" && c.observationsDigest() != pin {
		return fmt.Errorf("archived Promptfoo observations differ from the reviewed projection")
	}
	for _, g := range c.Grades {
		switch g.Status {
		case "passed", "failed", "missing_case", "missing_assertion", "duplicate_case", "duplicate_assertion", "ambiguous_selector", "control_mismatch", "grader_error", "missing_grade":
		default:
			return fmt.Errorf("invalid Promptfoo assertion status")
		}
	}
	for _, item := range c.items(digest, manifest.Lineage.Trust) {
		if err := item.Seal(""); err != nil || !byID[item.ID] {
			return fmt.Errorf("archived Promptfoo assertions do not match their scope and observations")
		}
	}
	return nil
}
