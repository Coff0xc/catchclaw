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
	if len(claim.Components) > 0 && item.Component != "" && !foldIn(claim.Components, item.Component) {
		return false
	}
	if len(item.Claims) > 0 && !foldIn(item.Claims, claim.ID) {
		return false
	}
	controls := claimControls(claim)
	if len(controls) > 0 {
		if len(item.Controls) == 0 {
			return false
		}
		if !intersectsFold(controls, item.Controls) {
			return false
		}
	}
	return true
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
		if foldIn(right, candidate) {
			return true
		}
	}
	return false
}
