package workbench

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	auditPageSchema    = "catchclaw.audit-page/v1"
	auditReceiptSchema = "catchclaw.audit-receipt/v1"
	auditPageSize      = 64
	maxAuditOrdinal    = 1<<53 - 1
	// MaxAuditPageBytes applies to both independent and HTTP verification.
	MaxAuditPageBytes = 128 << 10
)

var errAuditPacket = errors.New("expected one complete redacted audit page with a matching predecessor and identifiers")

// This allowlist is deliberately separate from activity. A new journal
// field never becomes part of an export simply because it was added.
type auditItem struct {
	Sequence uint64    `json:"sequence"`
	At       time.Time `json:"at"`
	Role     string    `json:"role"`
	Action   string    `json:"action"`
	Added    int       `json:"added"`
	RecordID string    `json:"record_id"`
}

type auditPosition struct {
	SourceID   string `json:"source_id"`
	SnapshotID string `json:"snapshot_id"`
	HighWater  uint64 `json:"high_water"`
	Page       uint64 `json:"page"`
	After      uint64 `json:"after"`
	Through    uint64 `json:"through"`
	Count      uint64 `json:"count"`
}

type auditPage struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	auditPosition
	Predecessor *auditAck   `json:"predecessor,omitempty"`
	Records     []auditItem `json:"records"`
	BatchID     string      `json:"batch_id"`
}

type auditAck struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	Result string `json:"result"`
	auditPosition
	PreviousID string `json:"previous_id,omitempty"`
	BatchID    string `json:"batch_id"`
	ReceiptID  string `json:"receipt_id"`
}

func auditID(v any) string {
	id, err := evidence.HashValue(v)
	if err != nil {
		return ""
	}
	return id
}

func auditHash(id string) bool {
	return len(id) == len(evidence.HashPrefix)+64 && evidence.IsHash(id)
}

func readAuditJSON(raw []byte, v any) bool {
	if len(raw) == 0 || len(raw) > MaxAuditPageBytes || !utf8.Valid(raw) ||
		bytes.Count(raw, []byte("{")) > auditPageSize+2 || bytes.Count(raw, []byte("[")) > 1 {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(v) != nil {
		return false
	}
	actual, err := evidence.HashJSON(raw)
	return err == nil && actual == auditID(v)
}

func (a auditItem) allowed() bool {
	if a.At.IsZero() || a.At.Location() != time.UTC || a.Added < 0 || a.Added > maxReports ||
		a.Sequence == 0 || a.Sequence > maxAuditOrdinal {
		return false
	}
	// Match the recorded role/action pair as well as the operation name.
	// No live principal or access policy is needed at the receiving end.
	p := principal{Role: a.Role}
	switch a.Action {
	case "seen":
		return p.can(readCases)
	case "analysis", "advisory", "sample", "import", "assign", "acknowledge", "exception":
		return p.can(manage)
	case "verify", "refund", "material":
		return p.can(verify)
	case "original", "refund-report", "brief", "regression_pack":
		return p.can(evidenceAccess)
	case "dispatch":
		return p.Role == "service" || p.can(manage)
	default:
		return false
	}
}

func (a auditItem) id(source string) string {
	a.RecordID = ""
	return auditID(struct {
		Schema string    `json:"schema"`
		Source string    `json:"source_id"`
		Item   auditItem `json:"record"`
	}{"catchclaw.audit-record/v1", source, a})
}

func (p auditPosition) valid() bool {
	return auditHash(p.SourceID) && auditHash(p.SnapshotID) && p.Page > 0 &&
		p.HighWater <= maxAuditOrdinal && p.Page <= p.HighWater && p.After < p.Through &&
		p.After >= p.Page-1 && p.After <= (p.Page-1)*auditPageSize && p.Through == min(p.After+auditPageSize, p.HighWater) &&
		p.Count == p.Through-p.After
}

func (a auditAck) id() string {
	a.ReceiptID = ""
	return auditID(a)
}

func (a auditAck) valid() bool {
	return a.Schema == auditReceiptSchema && a.Mode == "synthetic" && a.Result == "verified_offline" &&
		a.auditPosition.valid() && auditHash(a.BatchID) && auditHash(a.ReceiptID) &&
		((a.Page == 1 && a.PreviousID == "") || (a.Page > 1 && auditHash(a.PreviousID))) && a.id() == a.ReceiptID
}

func (p auditPage) id() string {
	p.BatchID = ""
	return auditID(p)
}

// A small previous receipt is carried instead of nesting previous pages.
// A new snapshot can start only at the end of the preceding fixed window.
func (p *auditPage) follows() bool {
	prev := p.Predecessor
	if prev == nil {
		return p.Page == 1 && p.After == 0
	}
	if !prev.valid() || prev.SourceID != p.SourceID || prev.Page+1 != p.Page || prev.Through != p.After {
		return false
	}
	if prev.Through == prev.HighWater {
		return p.HighWater > prev.HighWater && p.SnapshotID != prev.SnapshotID
	}
	return p.HighWater == prev.HighWater && p.SnapshotID == prev.SnapshotID
}

func (p *auditPage) ack() auditAck {
	a := auditAck{Schema: auditReceiptSchema, Mode: "synthetic", Result: "verified_offline", auditPosition: p.auditPosition, BatchID: p.BatchID}
	if p.Predecessor != nil {
		a.PreviousID = p.Predecessor.ReceiptID
	}
	a.ReceiptID = a.id()
	return a
}

func checkAuditPage(raw []byte) (auditAck, error) {
	var p auditPage
	if !readAuditJSON(raw, &p) || p.Schema != auditPageSchema || p.Mode != "synthetic" || !p.valid() ||
		uint64(len(p.Records)) != p.Count || !auditHash(p.BatchID) || !p.follows() || p.id() != p.BatchID {
		return auditAck{}, errAuditPacket
	}
	for i, item := range p.Records {
		if item.Sequence != p.After+uint64(i)+1 || !item.allowed() || !auditHash(item.RecordID) || item.RecordID != item.id(p.SourceID) {
			return auditAck{}, errAuditPacket
		}
	}
	ack := p.ack()
	if !auditHash(ack.ReceiptID) {
		return auditAck{}, errAuditPacket
	}
	return ack, nil
}

// AuditReceipt independently validates one redacted page and emits its
// deterministic offline check. It uses no credentials, files, database or
// network and does not advance any sender. The original workspace must
// match this receipt to its own pending page before advancing its cursor.
func AuditReceipt(raw []byte) ([]byte, error) {
	ack, err := checkAuditPage(raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(ack)
}
