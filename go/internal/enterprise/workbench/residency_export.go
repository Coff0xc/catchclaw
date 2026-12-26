package workbench

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/residency"
)

// Deliberately no embedding, arbitrary labels, maps or string-valued fields.
// The same representation is used for the output file and standard output.
type supportCounts struct {
	Cases    int `json:"case_count"`
	Reports  int `json:"report_count"`
	Analyses int `json:"analysis_count"`
}

func supportProjection(v recoveryReport) supportCounts {
	return supportCounts{Cases: v.Cases, Reports: v.Originals, Analyses: v.Analyses}
}

func (r recoveryRequest) projected() bool {
	return r.Action == residency.Audit || r.Action == residency.Support
}

func (r recoveryRequest) writeResult(output io.Writer, v recoveryReport) error {
	enc := json.NewEncoder(output)
	switch r.Action {
	case deliveryReference, inspectDelivery:
		if v.Delivery == nil {
			return errDeliveryProof
		}
		return enc.Encode(v.Delivery)
	case recoveryInspect:
		if v.Preview == nil {
			return errRecoveryInvalid
		}
		return enc.Encode(v.Preview)
	case residency.Support:
		return enc.Encode(supportProjection(v))
	case residency.Audit:
		return enc.Encode(struct {
			PageVerified bool `json:"page_verified"`
		}{true})
	case residency.Backup, residency.Restore:
		return enc.Encode(v)
	default:
		return residency.ErrDenied
	}
}

// The normal recovery verification has already rebuilt the ledger against
// the exact live journal. Reuse only a previously frozen outstanding page.
// An export neither creates a batch nor advances its cursor.
func (d *recoveryDesignation) captureAudit(l auditLedger) error {
	if d == nil || d.request.Action != residency.Audit {
		return nil
	}
	if d.decision.CrossRegion || l.pending == nil || (l.state != "pending" && l.state != "retried") ||
		l.pending.BatchID != d.request.Expected {
		return errAuditChanged
	}
	page, err := json.Marshal(l.pending)
	if err != nil {
		return errAuditPacket
	}
	ack, err := checkAuditPage(page)
	if err != nil || ack != l.pending.ack() {
		return errAuditPacket
	}
	d.page = page
	return nil
}

// Materialization and full replay occur on the source side. Only a typed
// projection or the original same-region pending page enters this stage.
func (g recoveryGuard) publishProjection(v recoveryReport) error {
	d := g.designation
	if d == nil || d.file == nil || !g.current() {
		return residency.ErrDenied
	}
	var name string
	var data []byte
	switch d.request.Action {
	case residency.Support:
		raw, err := json.Marshal(supportProjection(v))
		if err != nil {
			return errRecoveryInvalid
		}
		name, data = "support-counts.json", append(raw, '\n')
	case residency.Audit:
		if d.decision.CrossRegion || len(d.page) == 0 {
			return residency.ErrDenied
		}
		name, data = "audit-page.json", d.page
	default:
		return residency.ErrDenied
	}
	target := d.request.Target
	stage, err := os.MkdirTemp(filepath.Dir(target), ".catchclaw-projection-")
	if err != nil {
		return errRecoveryWrite
	}
	defer os.Remove(stage)
	defer os.Remove(filepath.Join(stage, name))
	if err := writeRecoveryFile(filepath.Join(stage, name), data); err != nil {
		return err
	}
	return publishRecovery(stage, target, name, g)
}
