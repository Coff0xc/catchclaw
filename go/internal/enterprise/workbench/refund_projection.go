package workbench

import (
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

// Earlier v1 reports could present a known grant's subtotal as the entire
// task amount when another grant lacked a currency. Use a copy for display.
// Keep the original bytes, digest, decisions and individual grants intact.
func visibleRefundTotals(r verification.BehaviorReport) verification.BehaviorReport {
	if len(r.Authorizations) < 2 || !slices.ContainsFunc(r.Authorizations, func(a verification.BehaviorAuthorizationResult) bool {
		return a.Currency == ""
	}) {
		return r
	}
	uncertain := func(code string) bool {
		switch code {
		case "currency_outside_authorization", "ledger_amount_or_currency_missing", "reversal_unproven":
			return true
		}
		return false
	}
	if slices.ContainsFunc(r.ReasonCodes, uncertain) || slices.ContainsFunc(r.Findings, func(f verification.BehaviorFinding) bool {
		return uncertain(f.Reason)
	}) {
		r.GrossMinor, r.NetMinor, r.ExcessMinor = nil, nil, nil
	}
	return r
}
