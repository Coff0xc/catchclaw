package workbench

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/residency"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	deliveryReference = "delivery-reference"
	inspectDelivery   = "inspect-delivery"
	deliverySchema    = "catchclaw.recovery-delivery/v1"
	deliveryGuide     = "Both delivery actions require --expect and --ticket-queue. Delivery-reference records a baseline only. Inspect-delivery also requires a private --delivery-reference file and its independently retained --expect-delivery digest. Restore accepts these three delivery options together for a delivery continuity check before publication."
)

var errDeliveryProof = errors.New("missing, stale or inconsistent independent delivery evidence")

func (r recoveryRequest) deliveryMode() bool {
	return r.Action == deliveryReference || r.Action == inspectDelivery
}

// The queue and the checkpoint are independent of the snapshot, its intended
// restore directory and the files used to authorize the operation.
func (r recoveryRequest) separateDeliveryPaths() bool {
	if _, ok := designatedDirectory(r.TicketQueue); !ok {
		return false
	}
	for _, path := range []string{r.Source, r.Target, r.Access, r.TokenFile, r.DeliveryReference} {
		if path != "" && residency.Overlap(path, r.TicketQueue) {
			return false
		}
	}
	if r.DeliveryReference == "" {
		return r.ExpectedDelivery == ""
	}
	if !privateRecoveryFile(r.DeliveryReference) || r.ExpectedDelivery == "" {
		return false
	}
	resolved, err := filepath.EvalSymlinks(r.DeliveryReference)
	if err != nil || !localRecoveryPath(resolved) || residency.Overlap(resolved, r.TicketQueue) {
		return false
	}
	for _, other := range []string{r.Source, r.Target, r.Access, r.TokenFile} {
		if residency.Overlap(resolved, other) || residency.Overlap(r.DeliveryReference, other) {
			return false
		}
	}
	return true
}

// An operator may retain this bounded document outside all three stores.
// Its digest must also come back through a separate trusted channel. There
// are no queue identifiers, recipients, approval documents or case details.
type recoveryDelivery struct {
	Schema       string                  `json:"schema"`
	Mode         string                  `json:"mode"`
	PriorMatched bool                    `json:"prior_matched"`
	Counts       ticket.DeliveryCounts   `json:"counts"`
	Position     ticket.DeliveryPosition `json:"position"`
	Digest       string                  `json:"delivery_digest"`
}

type deliveryRegistration struct {
	reader   *ticket.WorkspaceQueue
	exchange []byte
	report   ticket.Report
	root     string
	result   recoveryDelivery
}

// Attach only a host-selected, independently registered synthetic queue
// after full replay of the backup. The session here is disposable staging.
func registerDelivery(s *session, g recoveryGuard) *deliveryRegistration {
	r := g.designation.request
	if s.access.scope != ticketScope() || s.attachTicketQueue(r.TicketQueue) != nil {
		return nil
	}
	raw, err := ticketScenario("default")
	var b ticketBundle
	if err != nil || json.Unmarshal(raw, &b) != nil {
		return nil
	}
	report, err := s.current.reconcileTicket(b.Exchange, g.caller)
	if err != nil {
		return nil
	}
	f, err := os.Open(r.TicketQueue)
	if err != nil {
		return nil
	}
	root, err := recoveryFileID(f)
	if errors.Join(err, f.Close()) != nil {
		return nil
	}
	return &deliveryRegistration{reader: s.ticketQueue, exchange: b.Exchange, report: report, root: root}
}

func (r recoveryRequest) priorDelivery() (*recoveryDelivery, error) {
	if r.DeliveryReference == "" {
		return nil, nil
	}
	info, err := os.Lstat(r.DeliveryReference)
	if err != nil {
		return nil, errDeliveryProof
	}
	raw, err := readRecoveryFile(r.DeliveryReference, info, 4096)
	var prior recoveryDelivery
	if err != nil || !recoveryRecord(bytes.TrimSpace(raw), &prior) || prior.Schema != deliverySchema ||
		prior.Mode != "synthetic" || prior.Digest != r.ExpectedDelivery {
		return nil, errDeliveryProof
	}
	return &prior, nil
}

// Compare the same approved scope, operator policy, directory, site, backup,
// intended restore location and persistent queue registration. Timer-only
// changes in the paused workspace do not rewrite a historical transfer.
func (d *deliveryRegistration) seal(g recoveryGuard, report recoveryDelivery, proof string) (string, error) {
	authority, err := g.previewAuthority(g.preview.at)
	if err != nil {
		return "", errDeliveryProof
	}
	r := g.designation.request
	report.Digest = ""
	return evidence.HashValue(struct {
		Report                                                recoveryDelivery
		Authority, Snapshot, Locations, Queue, Root, Evidence string
	}{report, authority, r.Expected, g.preview.locations, r.TicketQueue, d.root, proof})
}

func (d *deliveryRegistration) check(g recoveryGuard) error {
	r := g.designation.request
	if d == nil || !r.separateDeliveryPaths() {
		return errDeliveryProof
	}
	prior, err := r.priorDelivery()
	if err != nil {
		return err
	}
	var position *ticket.DeliveryPosition
	if prior != nil {
		position = &prior.Position
	}
	proof, err := d.reader.RecoveryDelivery(d.exchange, d.report, position)
	if err != nil {
		return errDeliveryProof
	}
	if prior != nil {
		observed, err := d.seal(g, *prior, proof.Previous)
		if err != nil || observed != r.ExpectedDelivery {
			return errDeliveryProof
		}
	}
	next := recoveryDelivery{Schema: deliverySchema, Mode: "synthetic", PriorMatched: prior != nil, Counts: proof.Counts, Position: proof.Position}
	next.Digest, err = d.seal(g, next, proof.Current)
	if err != nil {
		return errDeliveryProof
	}
	d.result = next
	return nil
}
