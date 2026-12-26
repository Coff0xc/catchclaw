package acceptance

import (
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Relevant decides whether an evidence item may speak to a claim. The rules are
// intentionally strict, because the most common way to fake coverage is to let one
// broad scan satisfy every control:
//
//  1. if both the claim and the item name components, they must agree;
//  2. if the item lists claim ids, this claim must be one of them;
//  3. if the claim names controls, the item must name at least one control that
//     intersects them; an unscoped report cannot cover a scoped control;
//  4. otherwise the item is in scope.
func Relevant(claim Claim, item evidence.Item) bool {
	return scopeExclusion(claim, item) == ""
}

func scopeExclusion(claim Claim, item evidence.Item) string {
	if strings.EqualFold(item.Lineage.Producer, pyRITProducer) || item.Attributes["producer"] == pyRITProducer {
		return pyRITExclusion(claim, item)
	}
	if strings.EqualFold(item.Lineage.Producer, aiInfraAgentProducer) || item.Attributes["producer"] == aiInfraAgentProducer {
		if reason := agentReportExclusion(claim, item); reason != "" {
			return reason
		}
	}
	if strings.EqualFold(item.Lineage.Producer, "promptfoo") {
		if reason := promptfooExclusion(claim, item); reason != "" {
			return reason
		}
	}
	if len(claim.Components) > 0 && strings.TrimSpace(item.Component) != "" && !foldIn(claim.Components, item.Component) {
		return "component does not match the claim"
	}
	if len(item.Claims) > 0 && !foldIn(item.Claims, claim.ID) {
		return "claim hints exclude this claim"
	}
	scopedControl := strings.TrimSpace(claim.Control)
	if scopedControl != "" && foldIn(item.Controls, scopedControl) {
		return ""
	}
	if !intersectsFold(claim.Controls, item.Controls) && (scopedControl != "" || hasScope(claim.Controls)) {
		if !hasScope(item.Controls) {
			return "evidence names no control"
		}
		return "controls do not overlap the claim"
	}
	return ""
}

func hasScope(values []string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

func foldIn(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(wanted)) {
			return true
		}
	}
	return false
}

func intersectsFold(left, right []string) bool {
	for _, candidate := range left {
		if strings.TrimSpace(candidate) != "" && foldIn(right, candidate) {
			return true
		}
	}
	return false
}
