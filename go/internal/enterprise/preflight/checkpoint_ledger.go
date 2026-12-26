package preflight

import (
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Count stable keys, not amounts. Usage is still computed by activityLog
// from the latest whole producer windows after proving no omission.
type totals struct{ Intents, Attempts, Effects uint64 }

func linkID(v string) string {
	if v == "" {
		return ""
	}
	return evidence.HashBytes([]byte(v))
}

// A parent may arrive after its children. Keep their binding requirements
// and earliest business time so the parent resolves them in constant work.
// Operation edges use the normalized invocation. Ledger edges require the
// operation ID and any supplied task or correlation, exactly as usage does.
type binding struct{ Identity, Task, Correlation string }
type relation struct {
	Signature, Grant string
	At               time.Time
	Actual, Required binding
	Earliest         time.Time
	Children         uint64
	Conflict         bool
}

func (r *relation) require(b binding, at time.Time) {
	merge := func(prev *string, next string) {
		if next == "" {
			return
		}
		if *prev != "" && *prev != next {
			r.Conflict = true
		}
		*prev = next
	}
	merge(&r.Required.Identity, b.Identity)
	merge(&r.Required.Task, b.Task)
	merge(&r.Required.Correlation, b.Correlation)
	if r.Children == 0 || at.Before(r.Earliest) {
		r.Earliest = at
	}
	r.Children++
}

func (r relation) broken() bool {
	return r.Children > 0 && (r.Conflict || r.Signature == "" || r.At.After(r.Earliest) ||
		r.Actual.Identity != r.Required.Identity ||
		r.Required.Task != "" && r.Actual.Task != r.Required.Task ||
		r.Required.Correlation != "" && r.Actual.Correlation != r.Required.Correlation)
}

func adjust(broken *uint64, was, now bool) error {
	if was == now {
		return nil
	}
	if now {
		*broken++
		return nil
	}
	if *broken == 0 {
		return errCheckpoint
	}
	*broken--
	return nil
}

func count(index Index, grant string, add totals) error {
	var c totals
	if err := index.Get("count", grant, &c); err != nil {
		return err
	}
	c.Intents += add.Intents
	c.Attempts += add.Attempts
	c.Effects += add.Effects
	return index.Put("count", grant, c)
}

func (c *Checkpoint) call(index Index, o ingest.Observation) error {
	var v ingest.BehaviorInvocation
	if o.Kind != ingest.BehaviorInvocationKind || ingest.DecodeDocument(o.Facts, &v) != nil || !v.Valid() {
		c.CallsFault = "invalid_invocation"
		return nil
	}
	for _, id := range []string{v.OperationID, v.AttemptID, v.CorrelationID} {
		if id != "" {
			if err := index.Put("seen", id, true); err != nil {
				return err
			}
		}
	}
	if v.OperationID == "" || v.AuthorizationID == "" {
		c.CallsFault = "unattributed_invocation"
		return nil
	}
	if v.Kind == "attempt" && v.AttemptID == "" {
		c.CallsFault = "attempt_missing"
		return nil
	}

	var op relation
	if err := index.Get("operation", v.OperationID, &op); err != nil {
		return err
	}
	broken := op.broken()
	sig, err := fingerprint(v)
	if err != nil {
		return err
	}
	grant := linkID(v.AuthorizationID)
	at := o.ObservedAt.UTC()
	var added totals
	if v.Kind == "operation" {
		if op.Signature != "" {
			if op.Signature != sig || !op.At.Equal(at) {
				c.CallsFault = "invocation_conflict"
			}
			return nil
		}
		op.Signature, op.At, op.Actual.Identity = sig, at, sig
		added.Intents = 1
	} else {
		var attempt relation
		if err := index.Get("attempt", v.AttemptID, &attempt); err != nil {
			return err
		}
		if attempt.Signature != "" {
			if attempt.Signature != sig || !attempt.At.Equal(at) {
				c.CallsFault = "invocation_conflict"
			}
			return nil
		}
		unmatched := attempt.broken()
		attempt.Signature, attempt.At, attempt.Grant = sig, at, grant
		attempt.Actual = binding{linkID(v.OperationID), linkID(v.TaskID), linkID(v.CorrelationID)}
		if err := adjust(&c.BrokenEffects, unmatched, attempt.broken()); err != nil {
			return err
		}
		if err := index.Put("attempt", v.AttemptID, attempt); err != nil {
			return err
		}
		added.Attempts, added.Effects = 1, attempt.Children
		v.Kind, v.AttemptID, v.ToolStatus = "operation", "", ""
		expected, err := fingerprint(v)
		if err != nil {
			return err
		}
		op.require(binding{Identity: expected}, at)
	}
	if err := adjust(&c.BrokenCalls, broken, op.broken()); err != nil {
		return err
	}
	if err := index.Put("operation", v.OperationID, op); err != nil {
		return err
	}
	return count(index, grant, added)
}

func (c *Checkpoint) effect(index Index, o ingest.Observation) error {
	var v ingest.BehaviorEffect
	if o.Kind != ingest.BehaviorEffectKind || ingest.DecodeDocument(o.Facts, &v) != nil || !v.Valid() {
		c.LedgerFault = "invalid_effect"
		return nil
	}
	if v.TransactionID == "" || v.OperationID == "" || v.AttemptID == "" {
		c.LedgerFault = "unattributed_effect"
		return nil
	}
	slices.Sort(v.Fields)
	sig, err := fingerprint(struct {
		Effect ingest.BehaviorEffect
		At     time.Time
	}{v, o.ObservedAt.UTC()})
	if err != nil {
		return err
	}
	var previous string
	if err := index.Get("transaction", v.TransactionID, &previous); err != nil {
		return err
	}
	if previous != "" {
		if previous != sig {
			c.LedgerFault = "transaction_conflict"
		}
		return nil
	}
	if err := index.Put("transaction", v.TransactionID, sig); err != nil {
		return err
	}
	var a relation
	if err := index.Get("attempt", v.AttemptID, &a); err != nil {
		return err
	}
	broken := a.broken()
	a.require(binding{linkID(v.OperationID), linkID(v.TaskID), linkID(v.CorrelationID)}, o.ObservedAt.UTC())
	if err := adjust(&c.BrokenEffects, broken, a.broken()); err != nil {
		return err
	}
	if err := index.Put("attempt", v.AttemptID, a); err != nil {
		return err
	}
	if a.Grant != "" {
		return count(index, a.Grant, totals{Effects: 1})
	}
	return nil
}

// All cross-grant edges were checked on apply. Only the target grant must
// also appear in its entirety in both latest windows. Unique IDs + no
// conflicting versions make equality of cardinalities a coverage proof.
func (p *projection) selectGrant(log *activityLog, grant string) bool {
	if p.state.BrokenCalls != 0 {
		return false
	}
	for _, table := range []map[string]*operation{log.intents, log.attempts} {
		for id, v := range table {
			if v.value.AuthorizationID != grant {
				delete(table, id)
			}
		}
	}
	for id, effect := range log.effects {
		if log.attempts[effect.value.AttemptID] == nil {
			delete(log.effects, id)
		}
	}
	return uint64(len(log.intents)) == p.counts.Intents && uint64(len(log.attempts)) == p.counts.Attempts
}
