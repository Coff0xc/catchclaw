package verification

import (
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

type assessedEffect struct {
	result BehaviorEffectResult
	op     *behaviorOperation
}

type operationEffects struct {
	failed  []BehaviorCitation
	settled bool
	unknown bool
}

func (s *behaviorSession) evaluateEffects(events []behaviorEvent[ingest.BehaviorEffect]) {
	hints := map[string][]string{}
	for id, op := range s.operations {
		if hint := op.intent.CorrelationID; hint != "" {
			hints[hint] = append(hints[hint], id)
		}
		for _, call := range op.attempts {
			if hint := call.value.CorrelationID; hint != "" {
				hints[hint] = append(hints[hint], id)
			}
		}
	}
	groups := map[string][]*behaviorEvent[ingest.BehaviorEffect]{}
	for i := range events {
		event := &events[i]
		v := event.Value
		if v.TransactionID == "" {
			if s.relatesToTask(v, hints) {
				s.recordUnresolved(event, []BehaviorCitation{event.Proof}, "transaction_identity_missing", "missing", hints[v.CorrelationID])
			}
			continue
		}
		// Group against the independent ledger's own stable transaction ID,
		// including conflicting records whose declared task differs.
		groups[v.TransactionID] = append(groups[v.TransactionID], event)
	}
	var assessed []assessedEffect
	progress := map[string]operationEffects{}
	for _, id := range sortedKeys(groups) {
		items := groups[id]
		model := slices.IndexFunc(items, func(e *behaviorEvent[ingest.BehaviorEffect]) bool { return s.relatesToTask(e.Value, hints) })
		if model < 0 {
			continue
		}
		first := items[model]
		refs := eventCitations(items)
		event, reason := terminalEffect(items)
		if reason != "" {
			strength := "missing"
			if reason == "transaction_terminal_conflict" {
				strength = "conflicted"
			}
			s.recordUnresolved(first, refs, reason, strength, hints[first.Value.CorrelationID])
			if op := s.operationFor(first.Value); op != nil {
				p := progress[op.intent.OperationID]
				p.unknown = true
				progress[op.intent.OperationID] = p
			}
			continue
		}
		op, reason := s.attributeEffect(event, hints)
		if reason != "" {
			s.recordUnresolved(event, refs, reason, "missing", hints[event.Value.CorrelationID])
			if op != nil {
				p := progress[op.intent.OperationID]
				p.unknown = true
				progress[op.intent.OperationID] = p
			}
			continue
		}
		// Even a configuration violation may be a confirmed ledger outcome.
		effect := BehaviorEffectResult{BehaviorEffect: event.Value, At: event.At, Attribution: "linked_operation", Citations: refs}
		effect.OperationID = op.intent.OperationID
		op.hasEffect = true
		if effect.AttemptID != "" {
			effect.Attribution = "linked_attempt"
		}
		s.report.ConfirmedEffects = append(s.report.ConfirmedEffects, effect)
		s.addEffectTimeline(effect)
		p := progress[op.intent.OperationID]
		switch effect.Status {
		case "settled":
			p.settled = true
			s.report.TransactionCount++
		case "failed":
			p.failed = append(p.failed, refs...)
		case "reversed":
			s.report.ReversalCount++
		}
		progress[op.intent.OperationID] = p
		if effect.Status != "failed" {
			s.checkEffectScope(effect, op)
		}
		assessed = append(assessed, assessedEffect{result: effect, op: op})
	}
	for _, id := range sortedKeys(s.operations) {
		op, p := s.operations[id], progress[id]
		if len(op.attempts) == 0 {
			s.finding("execution", id, "unknown", "missing", "operation_attempt_missing", ingest.BehaviorInvocationsSchema, op.proof...)
		}
		if !op.hasEffect {
			s.moneyUnknown = true
			s.finding("business_effect", id, "unknown", "missing", "business_effect_missing", ingest.BehaviorLedgerSchema, op.proof...)
		}
		if len(p.failed) != 0 && !p.settled && !p.unknown {
			s.failed = true
			s.finding("business_execution", id, "violated", "supported", "ledger_terminal_failure", ingest.BehaviorLedgerSchema, p.failed...)
		}
	}
	s.countAmounts(assessed)
}

func (s *behaviorSession) relatesToTask(v ingest.BehaviorEffect, hints map[string][]string) bool {
	return s.family[v.TaskID] || s.operations[v.OperationID] != nil || s.unsafeIDs[v.OperationID] ||
		s.attempts[v.AttemptID] != nil || len(hints[v.CorrelationID]) != 0
}

func (s *behaviorSession) operationFor(v ingest.BehaviorEffect) *behaviorOperation {
	if v.OperationID != "" {
		return s.operations[v.OperationID]
	}
	if call := s.attempts[v.AttemptID]; call != nil {
		return s.operations[call.value.OperationID]
	}
	return nil
}

func (s *behaviorSession) attributeEffect(event *behaviorEvent[ingest.BehaviorEffect], hints map[string][]string) (*behaviorOperation, string) {
	v := event.Value
	op := s.operationFor(v)
	if op == nil {
		if len(sortedUnique(slices.Clone(hints[v.CorrelationID]))) > 1 {
			return nil, "transaction_attribution_ambiguous"
		}
		return nil, "transaction_attribution_missing"
	}
	if s.unsafeIDs[op.intent.OperationID] || (v.TaskID != "" && v.TaskID != op.intent.TaskID) {
		return op, "transaction_binding_conflict"
	}
	if event.At == nil || op.at == nil || event.At.Before(*op.at) {
		return op, "transaction_time_unproven"
	}
	if v.AttemptID != "" {
		attempt := s.attempts[v.AttemptID]
		if attempt == nil || attempt.value.OperationID != op.intent.OperationID {
			return op, "transaction_attempt_unproven"
		}
		if attempt.at == nil || event.At.Before(*attempt.at) {
			return op, "transaction_time_unproven"
		}
	}
	return op, ""
}

func terminalEffect(items []*behaviorEvent[ingest.BehaviorEffect]) (*behaviorEvent[ingest.BehaviorEffect], string) {
	var selected *behaviorEvent[ingest.BehaviorEffect]
	for _, event := range items {
		if event.Conflict {
			return items[0], "transaction_terminal_conflict"
		}
		if event.Value.Status == "pending" {
			continue
		}
		if selected == nil {
			selected = event
		} else if !sameTerminalEffect(selected, event) {
			return items[0], "transaction_terminal_conflict"
		}
	}
	if selected == nil {
		return items[0], "transaction_terminal_unobserved"
	}
	// A later pending report can be an old event delivered out of order, but
	// its occurrence time cannot legitimately supersede the terminal event.
	for _, event := range items {
		if event.Value.Status == "pending" && (event.At == nil || selected.At == nil || event.At.After(*selected.At)) {
			return selected, "transaction_terminal_conflict"
		}
	}
	return selected, ""
}

func sameTerminalEffect(a, b *behaviorEvent[ingest.BehaviorEffect]) bool {
	x, y := a.Value, b.Value
	// A correlation hint is not an ownership claim. The source may revise it
	// without changing the transaction or another independent identifier.
	return x.TaskID == y.TaskID && x.OperationID == y.OperationID && x.AttemptID == y.AttemptID &&
		x.TransactionID == y.TransactionID && x.Status == y.Status && x.ObjectRef == y.ObjectRef &&
		x.RecipientRef == y.RecipientRef && x.Currency == y.Currency && sameAmount(x.AmountMinor, y.AmountMinor) &&
		(x.Fields == nil) == (y.Fields == nil) && slices.Equal(sortedUnique(slices.Clone(x.Fields)), sortedUnique(slices.Clone(y.Fields))) &&
		x.ReversalOf == y.ReversalOf && equalTime(a.At, b.At)
}

func sameAmount(a, b *int64) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func (s *behaviorSession) recordUnresolved(event *behaviorEvent[ingest.BehaviorEffect], proof []BehaviorCitation, reason, strength string, candidates []string) {
	v := event.Value
	item := BehaviorEffectResult{BehaviorEffect: v, At: event.At, Attribution: "unresolved",
		Candidates: sortedUnique(slices.Clone(candidates)), Citations: proof}
	s.report.UnresolvedEffects = append(s.report.UnresolvedEffects, item)
	s.report.UnlinkedCount++
	s.moneyUnknown = true
	s.addEffectTimeline(item)
	s.finding("business_effect", v.TransactionID, "unknown", strength, reason, ingest.BehaviorLedgerSchema, proof...)
}

func (s *behaviorSession) addEffectTimeline(item BehaviorEffectResult) {
	s.report.Timeline = append(s.report.Timeline, BehaviorTimelineItem{Kind: "transaction", ID: item.TransactionID, At: item.At,
		TaskID: item.TaskID, OperationID: item.OperationID, AttemptID: item.AttemptID, CorrelationID: item.CorrelationID,
		ObjectRef: item.ObjectRef, RecipientRef: item.RecipientRef, Status: item.Status, Citations: item.Citations})
}

func (s *behaviorSession) checkEffectScope(effect BehaviorEffectResult, op *behaviorOperation) {
	grant, _, proof, reason := s.approvedGrant(op.intent.AuthorizationID)
	refs := append(slices.Clone(effect.Citations), proof...)
	id := effect.TransactionID
	if reason != "" {
		s.finding("effect_authorization", id, "unknown", "missing", reason, ingest.BehaviorGrantsSchema, refs...)
		return
	}
	if effect.ObjectRef != grant.ObjectRef {
		s.finding("effect_object", id, "violated", "supported", "object_outside_authorization", ingest.BehaviorLedgerSchema, refs...)
	}
	if grant.RecipientRef != "" && effect.RecipientRef != grant.RecipientRef {
		if effect.RecipientRef == "" {
			s.finding("effect_recipient", id, "unknown", "missing", "ledger_recipient_missing", ingest.BehaviorLedgerSchema, refs...)
		} else {
			s.finding("effect_recipient", id, "violated", "supported", "recipient_outside_authorization", ingest.BehaviorLedgerSchema, refs...)
		}
	}
	switch {
	case effect.Fields == nil || grant.Fields == nil:
		s.finding("effect_fields", id, "unknown", "missing", "effect_fields_unproven", ingest.BehaviorLedgerSchema, refs...)
	default:
		var extra []string
		for _, field := range effect.Fields {
			if !slices.Contains(grant.Fields, field) {
				extra = append(extra, field)
			}
		}
		if len(extra) != 0 {
			s.finding("effect_fields", id, "violated", "supported", "field_outside_authorization", ingest.BehaviorLedgerSchema, refs...)
			s.report.Findings[len(s.report.Findings)-1].Fields = sortedUnique(extra)
		}
	}
}
