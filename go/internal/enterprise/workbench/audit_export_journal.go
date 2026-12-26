package workbench

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	auditPending      = "audit_pending"
	auditFailed       = "audit_failed"
	auditRetried      = "audit_retried"
	auditAcknowledged = "audit_acknowledged"
)

type auditStatus struct {
	Revision  string `json:"revision"`
	State     string `json:"state"`
	SourceID  string `json:"source_id"`
	HighWater uint64 `json:"high_water"`
	Through   uint64 `json:"through"`
	Page      uint64 `json:"page"`
	Count     uint64 `json:"count"`
	BatchID   string `json:"batch_id"`
	ReceiptID string `json:"receipt_id"`
	Newer     bool   `json:"newer"`
	Attempts  uint64 `json:"attempts"`
	HasMore   bool   `json:"has_more"`
}

// The journal is the only persistent authority. Delivery events carry
// a public source seed once, then only a batch or receipt digest. Rebuild
// the cursor and the outstanding page in a consistent read transaction.
type auditLedger struct {
	state, origin, source, anchor string
	eligible, attempts            uint64
	acceptedRaw, nextRaw          uint64
	pending                       *auditPage
	acknowledged                  *auditAck
}

func (l *auditLedger) status(head string) auditStatus {
	s := auditStatus{State: l.state, SourceID: l.source, HighWater: l.eligible, Attempts: l.attempts}
	s.Revision = auditID(struct{ Schema, Origin, Source, Head string }{"catchclaw.audit-cursor/v1", l.origin, l.source, head})
	if a := l.acknowledged; a != nil {
		s.Through, s.ReceiptID = a.Through, a.ReceiptID
		s.HighWater, s.Page, s.Count, s.BatchID = a.HighWater, a.Page, a.Count, a.BatchID
	}
	if p := l.pending; p != nil {
		s.HighWater, s.Page, s.Count, s.BatchID = p.HighWater, p.Page, p.Count, p.BatchID
	}
	s.HasMore = s.Through < l.eligible
	s.Newer = s.HighWater < l.eligible
	return s
}

func auditControl(action string) bool {
	switch action {
	case auditPending, auditFailed, auditRetried, auditAcknowledged:
		return true
	}
	return false
}

func projectAuditItem(a activity, ordinal uint64) auditItem {
	return auditItem{Sequence: ordinal, At: a.At, Role: a.Role, Action: a.Action, Added: a.Added}
}

// The public ordinal counts allowlisted actions only. Physical sequence
// positions remain internal. Each acknowledged range is disjoint, including
// when new actions arrive between an initial attempt and its retry.
func (l *auditLedger) next(events *bolt.Bucket) error {
	if l.pending != nil || (l.state != "ready" && l.state != "acknowledged") {
		return errInvalidState
	}
	p := &auditPage{Schema: auditPageSchema, Mode: "synthetic", Predecessor: l.acknowledged}
	p.SourceID, p.HighWater, p.Page = l.source, l.eligible, 1
	if prev := l.acknowledged; prev != nil {
		p.After, p.Page = prev.Through, prev.Page+1
		if prev.Through < prev.HighWater {
			p.HighWater, p.SnapshotID = prev.HighWater, prev.SnapshotID
		}
	}
	if p.SnapshotID == "" {
		p.SnapshotID = auditID(struct {
			Schema, Source, Anchor string
			HighWater              uint64
		}{
			"catchclaw.audit-window/v1", l.source, l.anchor, p.HighWater,
		})
	}
	p.Through = min(p.HighWater, p.After+auditPageSize)
	if p.Through <= p.After {
		return errInvalidState
	}
	p.Count = p.Through - p.After
	if !p.valid() {
		return errInvalidState
	}
	c := events.Cursor()
	start := binary.BigEndian.AppendUint64(nil, l.acceptedRaw+1)
	for k, data := c.Seek(start); k != nil; k, data = c.Next() {
		var a activity
		if json.Unmarshal(data, &a) != nil {
			return errInvalidState
		}
		if auditControl(a.Action) {
			continue
		}
		item := projectAuditItem(a, p.After+uint64(len(p.Records))+1)
		if !item.allowed() {
			return errInvalidState
		}
		item.RecordID = item.id(l.source)
		if !auditHash(item.RecordID) {
			return errInvalidState
		}
		p.Records = append(p.Records, item)
		if item.Sequence == p.Through {
			l.nextRaw = a.Sequence
			break
		}
	}
	if uint64(len(p.Records)) != p.Count {
		return errInvalidState
	}
	p.BatchID = p.id()
	if !auditHash(p.BatchID) {
		return errInvalidState
	}
	l.pending, l.state, l.attempts = p, "pending", 1
	return nil
}

// Exactly one transition is legal for each journal marker. No evidence or
// client-supplied identifiers are written to the marker. The handler and
// restart replay use the same checks.
func (l *auditLedger) transition(events *bolt.Bucket, action, seed string) (string, error) {
	if action == auditPending {
		first := l.source == ""
		if first {
			if !auditHash(seed) || !auditHash(l.origin) {
				return "", errInvalidState
			}
			l.source = auditID(struct{ Schema, Origin, Seed string }{"catchclaw.audit-source/v1", l.origin, seed})
		}
		if err := l.next(events); err != nil {
			return "", err
		}
		if first {
			return seed, nil
		}
		return l.pending.BatchID, nil
	}
	p := l.pending
	if p == nil {
		return "", errInvalidState
	}
	switch action {
	case auditFailed:
		if l.state != "pending" && l.state != "retried" {
			return "", errInvalidState
		}
		l.state = "failed"
	case auditRetried:
		if l.state != "failed" {
			return "", errInvalidState
		}
		l.state = "retried"
		l.attempts++
	case auditAcknowledged:
		if l.state != "pending" && l.state != "retried" {
			return "", errInvalidState
		}
		a := p.ack()
		if !auditHash(a.ReceiptID) {
			return "", errInvalidState
		}
		l.acknowledged, l.pending, l.acceptedRaw, l.state = &a, nil, l.nextRaw, "acknowledged"
		return a.ReceiptID, nil
	default:
		return "", errInvalidState
	}
	return p.BatchID, nil
}

// Validate the full chain against the live workspace head. A separate
// bounded cursor visits each exported range once during this walk. No
// unbounded collection or raw record bytes escape the transaction.
func (l *auditLedger) restore(ctx context.Context, tx *bolt.Tx, access accessControl, expected snapshot) error {
	meta, events := tx.Bucket(metadata), tx.Bucket(journal)
	var h workspaceHeader
	scope := access.scope
	if meta == nil || events == nil || !recoveryRecord(meta.Get([]byte("format")), &h) || !h.matchesIdentity(access) ||
		h.Scope != scope || h.Head != expected.head || h.Sequence != expected.sequence || h.Sequence > maxAuditOrdinal {
		return errInvalidState
	}
	l.state = "empty"
	var n uint64
	var head string
	err := events.ForEach(func(key, data []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var a activity
		n++
		if len(key) != 8 || binary.BigEndian.Uint64(key) != n || json.Unmarshal(data, &a) != nil || a.Sequence != n ||
			a.Previous != head || a.At.IsZero() {
			return errInvalidState
		}
		head = evidence.HashBytes(data)
		if n == 1 {
			// A per-stream seed is added when the first page is frozen.
			// Two previously identical journals then have distinct IDs.
			l.origin = auditID(struct {
				Schema  string
				Scope   boundary
				Genesis string
			}{"catchclaw.audit-origin/v1", scope, head})
		}
		if !auditControl(a.Action) {
			l.eligible++
			if !projectAuditItem(a, l.eligible).allowed() {
				return errInvalidState
			}
			l.anchor = head
			if l.state == "empty" {
				l.state = "ready"
			}
			return nil
		}
		minimal, err := json.Marshal(change{activity: a})
		if err != nil || !bytes.Equal(data, minimal) || a.Role != "admin" || a.Actor == "" || a.Added != 0 ||
			a.CaseID != "" || !auditHash(a.Target) {
			return errInvalidState
		}
		target, err := l.transition(events, a.Action, a.Target)
		if err != nil || target != a.Target {
			return errInvalidState
		}
		return nil
	})
	if err != nil || head != h.Head || n != h.Sequence {
		return errInvalidState
	}
	return nil
}
