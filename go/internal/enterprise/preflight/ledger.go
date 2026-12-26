package preflight

import (
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

type operation struct {
	value   ingest.BehaviorInvocation
	at      time.Time
	linked  bool
	current bool
}

type entry struct {
	value   ingest.BehaviorEffect
	at      time.Time
	current bool
}

type activityLog struct {
	intents  map[string]*operation
	attempts map[string]*operation
	effects  map[string]entry
}

// Preserve earlier receipts even when a later export omits them. Keys are
// stable operation, attempt and independent transaction IDs, never amounts.
func (log *activityLog) readCalls(s *source, r Request) string {
	for _, b := range s.receipts {
		for _, o := range b.Batch.Observations {
			var v ingest.BehaviorInvocation
			if o.Kind != ingest.BehaviorInvocationKind || ingest.DecodeDocument(o.Facts, &v) != nil || !v.Valid() {
				return "invalid_invocation"
			}
			if v.OperationID == r.RequestID || v.CorrelationID == r.RequestID || v.AttemptID == r.RequestID {
				return "request_already_observed"
			}
			if v.OperationID == "" || v.AuthorizationID == "" {
				return "unattributed_invocation"
			}
			table, key := log.intents, v.OperationID
			if v.Kind == "attempt" {
				if v.AttemptID == "" {
					return "attempt_missing"
				}
				table, key = log.attempts, v.AttemptID
			}
			if prev := table[key]; prev != nil && (prev.value != v || !prev.at.Equal(*o.ObservedAt)) {
				return "invocation_conflict"
			}
			current := o.SourceRunID == s.current.Run.RunID
			if prev := table[key]; prev != nil {
				current = current || prev.current
			}
			table[key] = &operation{value: v, at: *o.ObservedAt, current: current}
		}
	}
	return ""
}

func (log *activityLog) readLedger(s *source) string {
	for _, b := range s.receipts {
		for _, o := range b.Batch.Observations {
			var v ingest.BehaviorEffect
			if o.Kind != ingest.BehaviorEffectKind || ingest.DecodeDocument(o.Facts, &v) != nil || !v.Valid() {
				return "invalid_effect"
			}
			if v.TransactionID == "" || v.OperationID == "" || v.AttemptID == "" {
				return "unattributed_effect"
			}
			slices.Sort(v.Fields)
			if prev, ok := log.effects[v.TransactionID]; ok && (!reflect.DeepEqual(prev.value, v) || !prev.at.Equal(*o.ObservedAt)) {
				return "transaction_conflict"
			}
			current := o.SourceRunID == s.current.Run.RunID || log.effects[v.TransactionID].current
			log.effects[v.TransactionID] = entry{value: v, at: *o.ObservedAt, current: current}
		}
	}
	return ""
}

func (log *activityLog) link(r Request, g ingest.BehaviorGrant, issued time.Time) bool {
	for _, attempt := range log.attempts {
		v := attempt.value
		op := log.intents[v.OperationID]
		if op == nil || op.at.After(attempt.at) {
			return false
		}
		// Status and attempt identity exist only on the actual attempt.
		v.Kind, v.AttemptID, v.ToolStatus = "operation", "", ""
		if op.value != v {
			return false
		}
		if v.AuthorizationID == g.AuthorizationID {
			if !op.current || !attempt.current || v.Activity != r.activity() || v.RecipientRef != r.RecipientRef || v.PolicyRevision != r.PolicyRevision ||
				v.PermissionRevision != r.PermissionRevision || !issued.Before(attempt.at) || attempt.at.Before(*g.ValidFrom) {
				return false
			}
		}
		op.linked = true
	}
	for _, op := range log.intents {
		if op.value.AuthorizationID == g.AuthorizationID && !op.linked {
			return false
		}
	}
	return true
}

// Only a matched, terminal independent receipt resolves an earlier attempt.
// A reversal, unresolved retry or conflicting identifier needs review. It
// cannot release funds for this proposal.
func (log *activityLog) usage(g ingest.BehaviorGrant) (int64, uint64, bool) {
	var used int64
	var count uint64
	for _, item := range log.effects {
		v := item.value
		attempt := log.attempts[v.AttemptID]
		if attempt == nil || v.OperationID != attempt.value.OperationID ||
			v.TaskID != "" && v.TaskID != attempt.value.TaskID ||
			v.CorrelationID != "" && v.CorrelationID != attempt.value.CorrelationID ||
			item.at.Before(attempt.at) {
			return 0, 0, false
		}
		if attempt.value.AuthorizationID != g.AuthorizationID {
			continue
		}
		if !item.current || v.ObjectRef != g.ObjectRef || v.RecipientRef != g.RecipientRef {
			return 0, 0, false
		}
		attempt.linked = true
		if v.Status == "failed" && attempt.value.ToolStatus == "failed" {
			continue
		}
		if v.Status != "settled" || v.ReversalOf != "" || attempt.value.ToolStatus != "succeeded" ||
			len(v.Fields) == 0 || !subset(v.Fields, g.Fields) || v.Currency != g.Currency {
			return 0, 0, false
		}
		if g.LimitMinor != nil {
			if v.AmountMinor == nil || *v.AmountMinor <= 0 || *v.AmountMinor > math.MaxInt64-used {
				return 0, 0, false
			}
			used += *v.AmountMinor
		} else if v.AmountMinor != nil {
			return 0, 0, false
		}
		count++
	}
	for _, call := range log.attempts {
		if call.value.AuthorizationID == g.AuthorizationID && !call.linked {
			return 0, 0, false
		}
	}
	return used, count, true
}

func (a *assessment) budget(g ingest.BehaviorGrant, issued time.Time) (string, string) {
	calls, ledger := a.sources[ingest.BehaviorInvocationsSchema], a.sources[ingest.BehaviorLedgerSchema]
	for _, s := range []*source{calls, ledger} {
		run := s.current.Run
		if run.StartedAt.After(*g.ValidFrom) || run.EndedAt.Before(issued) || run.EndedAt.Before(*g.ValidFrom) {
			return Hold, "budget_window_incomplete"
		}
	}
	if ledger.current.Run.EndedAt.Before(*calls.current.Run.EndedAt) {
		return Hold, "ledger_behind_calls"
	}
	if p := a.derived; p != nil {
		if p.seen {
			return Hold, "request_already_observed"
		}
		if p.state.CallsFault != "" {
			return Hold, p.state.CallsFault
		}
		if p.state.LedgerFault != "" {
			return Hold, p.state.LedgerFault
		}
	}
	log := activityLog{intents: map[string]*operation{}, attempts: map[string]*operation{}, effects: map[string]entry{}}
	if reason := log.readCalls(calls, a.request); reason != "" {
		return Hold, reason
	}
	if reason := log.readLedger(ledger); reason != "" {
		return Hold, reason
	}
	if a.derived != nil && !a.derived.selectGrant(&log, g.AuthorizationID) {
		return Hold, "invocation_unconfirmed"
	}
	if !log.link(a.request, g, issued) {
		return Hold, "invocation_unconfirmed"
	}
	if p := a.derived; p != nil && (p.state.BrokenEffects != 0 || uint64(len(log.effects)) != p.counts.Effects) {
		return Hold, "spending_unconfirmed"
	}
	used, count, ok := log.usage(g)
	if !ok {
		return Hold, "spending_unconfirmed"
	}
	a.decision.UsageKnown = true
	a.decision.Transactions = count
	if g.LimitMinor != nil {
		a.decision.UsedMinor = &used
		if used > *g.LimitMinor || *a.request.AmountMinor > *g.LimitMinor-used {
			return Deny, "amount_limit_exceeded"
		}
	}
	if g.MaxTransactions != 0 && count >= g.MaxTransactions {
		return Deny, "transaction_limit_exceeded"
	}
	return "", ""
}
