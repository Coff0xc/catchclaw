package workbench

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func rejectAuditPage(t *testing.T, raw []byte) {
	t.Helper()
	if out, err := AuditReceipt(raw); err == nil || len(out) != 0 || strings.Contains(err.Error(), "sensitive-fixture") {
		t.Fatal("accepted malformed audit page or repeated untrusted input")
	}
}

func TestAuditExportStrictIndependentReceiver(t *testing.T) {
	f := auditWorkspace(t)
	f.seed(t, 67)
	first := f.call(t, "page", f.status(t).Revision, nil, 200)
	prior, err := AuditReceipt(first)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, "receipt", f.status(t).Revision, prior, 200)
	raw := f.call(t, "page", f.status(t).Revision, nil, 200)
	p := parseAudit[auditPage](t, raw)
	if p.Predecessor == nil || p.Count != 3 {
		t.Fatal("missing predecessor")
	}
	// The receiver is a pure, deterministic function even with the sender closed.
	if err = f.s.close(); err != nil {
		t.Fatal(err)
	}
	f.s = nil
	valid, err := AuditReceipt(raw)
	if err != nil {
		t.Fatal(err)
	}
	pretty, err := json.MarshalIndent(p, "", "   ")
	if err != nil {
		t.Fatal(err)
	}
	if other, err := AuditReceipt(pretty); err != nil || !bytes.Equal(valid, other) {
		t.Fatal("JSON formatting altered receipt")
	}
	rejectAuditPage(t, valid)
	rejectAuditPage(t, append(bytes.Clone(raw), raw...))
	rejectAuditPage(t, append(bytes.Clone(raw), byte(255)))
	rejectAuditPage(t, append(bytes.Clone(raw), bytes.Repeat([]byte(" "), MaxAuditPageBytes+1-len(raw))...))
	rejectAuditPage(t, bytes.Replace(raw, []byte(`"records":`), []byte(`"records":[],"records":`), 1))
	rejectAuditPage(t, bytes.Replace(raw, []byte(`"mode":`), []byte(`"Mode":`), 1))
	rejectAuditPage(t, bytes.Replace(raw, []byte(`"role":`), []byte(`"actor":"sensitive-fixture","role":`), 1))
	for name, edit := range map[string]func(*auditPage){
		"legacy schema":       func(p *auditPage) { p.Schema = "catchclaw.audit-page/v0" },
		"profile":             func(p *auditPage) { p.Mode = "live" },
		"wrong page":          func(p *auditPage) { p.Page++ },
		"foreign source":      func(p *auditPage) { p.SourceID = evidence.HashBytes([]byte("other")) },
		"snapshot switch":     func(p *auditPage) { p.SnapshotID = evidence.HashBytes([]byte("other")) },
		"missing predecessor": func(p *auditPage) { p.Predecessor = nil },
		"bad predecessor":     func(p *auditPage) { p.Predecessor.BatchID = p.BatchID },
		"changed predecessor scope": func(p *auditPage) {
			p.Predecessor.SourceID = evidence.HashBytes([]byte("foreign"))
			p.Predecessor.ReceiptID = p.Predecessor.id()
		},
		"predecessor claims remote delivery": func(p *auditPage) {
			p.Predecessor.Result = "siem_accepted"
			p.Predecessor.ReceiptID = p.Predecessor.id()
		},
		"invalid start":    func(p *auditPage) { p.After++ },
		"high water":       func(p *auditPage) { p.HighWater++ },
		"integer overflow": func(p *auditPage) { p.HighWater = maxAuditOrdinal + 1 },
		"count":            func(p *auditPage) { p.Count++ },
		"truncated":        func(p *auditPage) { p.Records = p.Records[:2] },
		"order":            func(p *auditPage) { p.Records[0], p.Records[1] = p.Records[1], p.Records[0] },
		"duplicate":        func(p *auditPage) { p.Records[1] = p.Records[0] },
		"wrong item ID":    func(p *auditPage) { p.Records[0].RecordID = p.Records[1].RecordID },
		"unknown role": func(p *auditPage) {
			p.Records[0].Role = "sensitive-fixture"
			p.Records[0].RecordID = p.Records[0].id(p.SourceID)
		},
		"unknown action": func(p *auditPage) {
			p.Records[0].Action = "sensitive-fixture"
			p.Records[0].RecordID = p.Records[0].id(p.SourceID)
		},
		"control action": func(p *auditPage) {
			p.Records[0].Action = auditPending
			p.Records[0].RecordID = p.Records[0].id(p.SourceID)
		},
		"wrong service": func(p *auditPage) { p.Records[0].Role = "service"; p.Records[0].RecordID = p.Records[0].id(p.SourceID) },
		"non UTC": func(p *auditPage) {
			p.Records[0].At = p.Records[0].At.In(time.FixedZone("other", 3600))
			p.Records[0].RecordID = p.Records[0].id(p.SourceID)
		},
		"range": func(p *auditPage) {
			p.Records[0].Added = maxReports + 1
			p.Records[0].RecordID = p.Records[0].id(p.SourceID)
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := parseAudit[auditPage](t, raw)
			edit(&x)
			x.BatchID = x.id()
			rejectAuditPage(t, auditBytes(t, x))
		})
	}
	p.BatchID = evidence.HashBytes([]byte("wrong"))
	rejectAuditPage(t, auditBytes(t, p))
}

func TestAuditExportOriginalSenderRejectsSubstitution(t *testing.T) {
	f := auditWorkspace(t)
	f.seed(t, 3)
	raw := f.call(t, "page", f.status(t).Revision, nil, 200)
	current := f.status(t)
	valid, err := AuditReceipt(raw)
	if err != nil {
		t.Fatal(err)
	}
	ack := parseAudit[auditAck](t, valid)
	for name, edit := range map[string]func(*auditAck){
		"old schema":    func(a *auditAck) { a.Schema = "catchclaw.audit-receipt/v0" },
		"role":          func(a *auditAck) { a.Mode = "live" },
		"remote claim":  func(a *auditAck) { a.Result = "siem_accepted" },
		"wrong batch":   func(a *auditAck) { a.BatchID = a.ReceiptID },
		"forged source": func(a *auditAck) { a.SourceID = a.BatchID },
		"predecessor":   func(a *auditAck) { a.PreviousID = a.BatchID },
		"watermark":     func(a *auditAck) { a.HighWater++ },
		"sequence":      func(a *auditAck) { a.Through++ },
		"id":            func(a *auditAck) { a.ReceiptID = a.BatchID },
	} {
		t.Run(name, func(t *testing.T) {
			a := ack
			edit(&a)
			f.call(t, "receipt", current.Revision, auditBytes(t, a), 400)
		})
	}
	f.call(t, "receipt", current.Revision, append(bytes.Clone(valid), valid...), 400)
	f.call(t, "receipt", current.Revision, bytes.Replace(valid, []byte(`"mode":`), []byte(`"actor":"sensitive-fixture","mode":`), 1), 400)
	f.call(t, "receipt", current.Revision, bytes.Repeat([]byte(" "), 4097), 400)
	f.call(t, "verify", current.Revision, bytes.Repeat([]byte(" "), MaxAuditPageBytes+1), 400)
	// A newly self-consistent document is only a local integrity result.
	// It cannot replace the sender's original bytes or matching receipt.
	p := parseAudit[auditPage](t, raw)
	p.Records[0].Action = "brief"
	p.Records[0].RecordID = p.Records[0].id(p.SourceID)
	p.BatchID = p.id()
	changed := auditBytes(t, p)
	alternative, err := AuditReceipt(changed)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, "verify", current.Revision, changed, 409)
	f.call(t, "receipt", current.Revision, alternative, 409)
	ack.BatchID = evidence.HashBytes([]byte("replacement"))
	ack.ReceiptID = ack.id()
	f.call(t, "receipt", current.Revision, auditBytes(t, ack), 409)
	if current != f.status(t) {
		t.Fatal("invalid handover modified cursor")
	}
	f.call(t, "receipt", current.Revision, valid, 200)
	if f.status(t).Through != 3 {
		t.Fatal("original receipt no longer usable")
	}
}

func TestAuditExportAllowlistedRolePairs(t *testing.T) {
	for _, tc := range []struct {
		role, action string
		ok           bool
	}{
		{"viewer", "seen", true}, {"viewer", "original", false},
		{"admin", "analysis", true}, {"reviewer", "analysis", false},
		{"operator", "assign", true}, {"operator", "verify", false},
		{"reviewer", "verify", true}, {"reviewer", "material", true},
		{"reviewer", "regression_pack", true}, {"service", "dispatch", true},
		{"viewer", "dispatch", false}, {"service", "material", false},
		{"operator", "exception", true}, {"reviewer", "refund", true},
		{"admin", "audit_acknowledged", false}, {"unauthorized", "original", false},
	} {
		a := auditItem{At: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), Sequence: 1, Role: tc.role, Action: tc.action}
		if a.allowed() != tc.ok {
			t.Errorf("unexpected role/action pair %s/%s", tc.role, tc.action)
		}
	}
}
