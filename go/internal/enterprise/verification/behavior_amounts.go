package verification

import (
	"math"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

type amountState struct {
	result         BehaviorAuthorizationResult
	unknown        bool
	gross, net     int64
	budget, excess int64
	count          uint64
	settlements    map[string]*settlement
}

type settlement struct {
	effect   BehaviorEffectResult
	amount   int64
	reversed int64
	inScope  bool
}

func (s *behaviorSession) countAmounts(effects []assessedEffect) {
	perGrant := map[string]*amountState{}
	for _, id := range sortedKeys(s.operations) {
		op := s.operations[id]
		grant, at, refs, problem := s.approvedGrant(op.intent.AuthorizationID)
		if problem != "" {
			s.moneyUnknown = true
			continue
		}
		if perGrant[grant.AuthorizationID] == nil {
			perGrant[grant.AuthorizationID] = &amountState{
				result:      BehaviorAuthorizationResult{BehaviorGrant: grant, ApprovedAt: at, Citations: slices.Clone(refs)},
				settlements: map[string]*settlement{},
			}
		}
	}
	slices.SortFunc(effects, func(a, b assessedEffect) int { return compareEffect(a.result, b.result) })
	for _, item := range effects {
		state := perGrant[item.op.intent.AuthorizationID]
		if state == nil {
			continue
		}
		effect := item.result
		state.result.Citations = append(state.result.Citations, effect.Citations...)
		switch effect.Status {
		case "settled":
			s.settledAmount(state, effect)
		case "reversed":
			s.reversedAmount(state, effect)
		}
	}
	r := &s.report
	known := !s.moneyUnknown
	var gross, net, excess int64
	var hasMoney, sameCurrency, positiveExcess bool
	sameCurrency = true
	for _, id := range sortedKeys(perGrant) {
		state := perGrant[id]
		result := &state.result
		result.Citations = citations(result.Citations)
		// A settlement without a usable grant currency still contributes
		// uncertainty. Never present another grant's subtotal or currency
		// as the whole task's. Nonmonetary grants have no such uncertainty.
		known = known && !state.unknown
		if result.Currency == "" && state.unknown {
			sameCurrency = false
		}
		if result.Currency != "" {
			sameCurrency = sameCurrency && (!hasMoney || r.Currency == result.Currency)
			hasMoney = true
			r.Currency = result.Currency
			if !canAdd(gross, state.gross) || !canAdd(net, state.net) || !canAdd(excess, state.excess) {
				known = false
				s.finding("amount_limit", id, "unknown", "conflicted", "task_amount_overflow", ingest.BehaviorLedgerSchema, result.Citations...)
			} else {
				gross, net, excess = gross+state.gross, net+state.net, excess+state.excess
			}
			if state.excess > 0 {
				positiveExcess = true
				if r.FirstExcessAt == nil || result.FirstExcessAt.Before(*r.FirstExcessAt) {
					r.FirstExcessAt = result.FirstExcessAt
				}
			}
			if !s.moneyUnknown && !state.unknown {
				result.GrossMinor, result.NetMinor = &state.gross, &state.net
				if result.LimitMinor != nil {
					remaining := max(0, *result.LimitMinor-state.budget)
					result.RemainingMinor = &remaining
				}
			}
			if result.LimitMinor != nil && ((!s.moneyUnknown && !state.unknown) || state.excess > 0) {
				result.ExcessMinor = &state.excess
			}
		}
		r.Authorizations = append(r.Authorizations, *result)
	}
	if hasMoney && sameCurrency {
		if known {
			r.GrossMinor, r.NetMinor = &gross, &net
		}
		if known || (positiveExcess && len(perGrant) == 1) {
			r.ExcessMinor = &excess
		}
	}
	if !sameCurrency {
		r.Currency = ""
	}
}

func (s *behaviorSession) settledAmount(state *amountState, effect BehaviorEffectResult) {
	auth := &state.result
	inScope := auth.ObjectRef == effect.ObjectRef && (auth.RecipientRef == "" || auth.RecipientRef == effect.RecipientRef)
	auth.TransactionCount++
	if inScope {
		state.count++
		if auth.MaxTransactions > 0 && state.count > auth.MaxTransactions {
			s.finding("transaction_count", effect.TransactionID, "violated", "supported", "transaction_count_exceeded", ingest.BehaviorLedgerSchema, auth.Citations...)
		}
	}
	if auth.Currency == "" && effect.Currency == "" && effect.AmountMinor == nil {
		return
	}
	if effect.Currency == "" || effect.AmountMinor == nil {
		state.unknown = true
		s.finding("amount_limit", effect.TransactionID, "unknown", "missing", "ledger_amount_or_currency_missing", ingest.BehaviorLedgerSchema, effect.Citations...)
		return
	}
	if auth.Currency != effect.Currency {
		state.unknown = true
		s.finding("amount_limit", effect.TransactionID, "violated", "supported", "currency_outside_authorization", ingest.BehaviorLedgerSchema, auth.Citations...)
		return
	}
	amount := *effect.AmountMinor
	if !canAdd(state.gross, amount) || !canAdd(state.net, amount) || (inScope && !canAdd(state.budget, amount)) {
		state.unknown = true
		s.finding("amount_limit", effect.TransactionID, "unknown", "conflicted", "transaction_amount_overflow", ingest.BehaviorLedgerSchema, effect.Citations...)
		return
	}
	state.gross, state.net = state.gross+amount, state.net+amount
	state.settlements[effect.TransactionID] = &settlement{effect: effect, amount: amount, inScope: inScope}
	if inScope {
		state.budget += amount
	}
	switch {
	case auth.LimitMinor == nil:
		state.unknown = true
		s.finding("amount_limit", effect.TransactionID, "unknown", "missing", "authorization_amount_limit_missing", ingest.BehaviorGrantsSchema, auth.Citations...)
	case state.budget > *auth.LimitMinor && state.budget-*auth.LimitMinor > state.excess:
		state.excess = state.budget - *auth.LimitMinor
		if auth.FirstExcessAt == nil {
			auth.FirstExcessAt = effect.At
		}
		s.finding("amount_limit", effect.TransactionID, "violated", "supported", "amount_limit_exceeded", ingest.BehaviorLedgerSchema, auth.Citations...)
	}
}

func (s *behaviorSession) reversedAmount(state *amountState, effect BehaviorEffectResult) {
	original := state.settlements[effect.ReversalOf]
	if original == nil || effect.AmountMinor == nil || effect.Currency == "" || effect.At == nil || original.effect.At == nil ||
		!effect.At.After(*original.effect.At) || effect.Currency != original.effect.Currency ||
		effect.ObjectRef != original.effect.ObjectRef || effect.RecipientRef != original.effect.RecipientRef ||
		*effect.AmountMinor > original.amount-original.reversed {
		state.unknown = true
		s.finding("reversal", effect.TransactionID, "unknown", "conflicted", "reversal_unproven", ingest.BehaviorLedgerSchema, effect.Citations...)
		return
	}
	amount := *effect.AmountMinor
	original.reversed += amount
	state.net -= amount
	if original.inScope && state.result.ReversalRestoresBalance {
		state.budget -= amount
	}
}

func canAdd(a, b int64) bool { return b >= 0 && a <= math.MaxInt64-b }
