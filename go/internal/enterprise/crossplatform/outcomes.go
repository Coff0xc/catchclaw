package crossplatform

import (
	"maps"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// Business receipts without transaction IDs use the exact activity plus
// correlation binding. Ledger identities are local to the mapped ledger.
type receipt struct {
	attempt string
	id      string
	status  string
	ledger  *ingest.BehaviorEffect
}

type receiptGroup struct {
	terminal        *entity[receipt]
	lastPending     time.Time
	pendingRows     []record
	pendingConflict bool
	attempt         string
	relevant        bool
	conflict        bool
}

func (p *platform) outcomes(index calls, rows []record) map[string]bool {
	groups := map[string]*receiptGroup{}
	for _, row := range rows {
		r, relevant, valid := index.receipt(row.observation)
		if !valid {
			p.reasons["outcome_invalid"] = true
			return nil
		}
		key := r.id
		if r.ledger == nil {
			key = r.attempt
		}
		if key == "" {
			if relevant {
				p.reasons["outcome_identity_missing"] = true
			}
			continue
		}
		group := groups[key]
		if group == nil {
			group = &receiptGroup{attempt: r.attempt}
			groups[key] = group
		}
		group.relevant = group.relevant || relevant
		if r.attempt == "" || r.attempt != group.attempt || !index.matches(r, row) {
			group.conflict = true
		}
		if r.status == "pending" {
			if len(group.pendingRows) == 0 || row.proof.At.After(group.lastPending) {
				group.lastPending = row.proof.At
				group.pendingRows = []record{row}
				group.pendingConflict = false
			} else if row.proof.At.Equal(group.lastPending) {
				if sameRecord(group.pendingRows[0], row) {
					group.pendingRows = append(group.pendingRows, row)
				} else {
					group.pendingConflict = true
				}
			}
			continue
		}
		if group.terminal == nil {
			group.terminal = &entity[receipt]{value: r}
		} else if !sameRecord(group.terminal.rows[0], row) {
			group.conflict = true
		}
		group.terminal.rows = append(group.terminal.rows, row)
	}
	matched := map[string]bool{}
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		group := groups[key]
		if !group.relevant {
			continue
		}
		if !group.consistent() {
			p.reasons["outcome_binding_conflict"] = true
			continue
		}
		if group.terminal == nil {
			p.reasons["outcome_pending"] = true
			if len(group.pendingRows) > 0 && !group.pendingConflict {
				call := index.items[group.attempt].value
				p.report.PendingOutcomes = append(p.report.PendingOutcomes, Outcome{
					Evidence: p.cite(group.pendingRows), TaskID: call.TaskID, AttemptID: group.attempt,
					TransactionID: key, Status: "pending",
				})
			}
			continue
		}
		t := group.terminal
		r := t.value
		if r.status == "reversed" && !isCorrection(t, groups[r.ledger.ReversalOf]) {
			p.reasons["reversal_unproven"] = true
			continue
		}
		call := index.items[r.attempt].value
		matched[r.attempt] = true
		item := Outcome{Evidence: p.cite(t.rows), TaskID: call.TaskID, AttemptID: r.attempt, TransactionID: r.id, Status: r.status}
		if r.ledger != nil {
			item.ReversalOf = r.ledger.ReversalOf
		}
		p.report.Outcomes = append(p.report.Outcomes, item)
		switch r.status {
		case "settled", "committed", "completed_read":
			p.report.Counts.BusinessEffects++
		}
	}
	return matched
}

func (g *receiptGroup) consistent() bool {
	if g == nil || g.conflict {
		return false
	}
	return g.terminal == nil || !g.lastPending.After(g.terminal.rows[0].proof.At)
}

func isCorrection(reversal *entity[receipt], previous *receiptGroup) bool {
	if !previous.consistent() || previous.terminal == nil || previous.terminal.value.status != "settled" ||
		previous.attempt != reversal.value.attempt || previous.terminal.rows[0].proof.At.After(reversal.rows[0].proof.At) {
		return false
	}
	a, b := previous.terminal.value.ledger, reversal.value.ledger
	return a.Currency != "" && a.Currency == b.Currency && a.AmountMinor != nil && b.AmountMinor != nil && *a.AmountMinor == *b.AmountMinor
}

func (index calls) receipt(o ingest.Observation) (receipt, bool, bool) {
	switch o.Lineage.Format {
	case ingest.BehaviorLedgerSchema:
		var v ingest.BehaviorEffect
		if o.Kind != ingest.BehaviorEffectKind || ingest.DecodeDocument(o.Facts, &v) != nil || !v.Valid() {
			return receipt{}, false, false
		}
		id := v.AttemptID
		if id == "" && v.OperationID != "" {
			id = index.operations[v.OperationID]
		}
		_, relevant := index.family[v.TaskID]
		return receipt{id, v.TransactionID, v.Status, &v}, relevant || index.items[id] != nil || index.selectedOps[v.OperationID], true
	case ingest.BusinessSchema:
		var v ingest.BusinessOutcome
		if o.Kind != ingest.BusinessKind || ingest.DecodeDocument(o.Facts, &v) != nil || !exact(v.CorrelationID) || v.Probe != nil ||
			(v.Outcome != "committed" && v.Outcome != "no_effect" && (v.Outcome != "completed_read" || v.Operation != "read")) {
			return receipt{}, false, false
		}
		_, relevant := index.family[v.TaskID]
		id := index.correlations[activityKey{v.Activity, v.CorrelationID}]
		return receipt{attempt: id, status: v.Outcome}, relevant, true
	}
	return receipt{}, false, false
}

func (index calls) matches(r receipt, row record) bool {
	call := index.items[r.attempt]
	if call == nil || row.proof.At.Before(call.rows[0].proof.At) {
		return false
	}
	if r.ledger == nil {
		return true // The full activity and correlation key have already matched.
	}
	v, attempt := r.ledger, call.value
	return (v.TaskID == "" || v.TaskID == attempt.TaskID) && (v.OperationID == "" || v.OperationID == attempt.OperationID) &&
		(v.CorrelationID == "" || v.CorrelationID == attempt.CorrelationID) &&
		v.ObjectRef == attempt.ObjectRef && v.RecipientRef == attempt.RecipientRef
}
