package ticket

import (
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	sendPending      = "pending_send"
	receiverOnly     = "receiver_recorded"
	confirmedReceipt = "confirmed_receipt"
)

// DeliveryPosition is a bounded, non-identifying cursor. The caller must
// compare the reconstructed evidence with an independently retained digest.
// No field in this cursor is an authorization or a source of queue time.
type DeliveryPosition struct {
	At     time.Time `json:"queue_at"`
	Events int       `json:"events"`
	Steps  []string  `json:"reservation_progress"`
}

type DeliveryCounts struct {
	Pending   int `json:"pending_send"`
	Recorded  int `json:"receiver_recorded"`
	Confirmed int `json:"confirmed_receipt"`
	Approval  int `json:"awaiting_approval"`
	Evidence  int `json:"missing_evidence"`
	Ownership int `json:"missing_ownership"`
}

// The two internal digests stay in memory. Only the typed counts, position
// and externally bound comparison belong in the local recovery report.
type DeliveryProof struct {
	Position          DeliveryPosition
	Counts            DeliveryCounts
	Current, Previous string `json:"-"`
}

// RecoveryDelivery replays the current workspace against the registration,
// then uses one consistent read of the two pinned stores. Never call update
// or reconcile here — even a receiver-only observation must stay that way.
func (w *WorkspaceQueue) RecoveryDelivery(exchange []byte, current Report, prior *DeliveryPosition) (DeliveryProof, error) {
	s, r, err := w.readPair(false)
	if err != nil || s.Paused || s.Retired || !validTime(s.At) || len(s.Grants) == 0 || len(s.History) == 0 || len(s.History) > 2048 {
		return DeliveryProof{}, errQueueState
	}
	input, err := PrepareInput(exchange, current, s.Directory)
	if err != nil {
		return DeliveryProof{}, errQueueState
	}
	_, digest, err := s.workspaceHandoff(exchange, input)
	if err != nil || digest != w.digest || len(s.Items) != len(input.items) {
		return DeliveryProof{}, errQueueState
	}
	var proof DeliveryProof
	if proof.Counts, err = s.recoveryCounts(input, digest, r); err != nil {
		return DeliveryProof{}, err
	}
	proof.Position = DeliveryPosition{At: s.At, Events: len(s.History), Steps: make([]string, 0, len(s.Outbox))}
	for _, h := range s.Outbox {
		step := sendPending
		if _, found := r.Receipts[h.ID]; found {
			step = receiverOnly
			if h.ReceiptID != "" {
				step = confirmedReceipt
			}
		}
		proof.Position.Steps = append(proof.Position.Steps, step)
	}
	if proof.Current, err = s.deliverySeal(digest, r, proof.Position); err != nil {
		return DeliveryProof{}, err
	}
	if prior != nil {
		if proof.Previous, err = s.deliverySeal(digest, r, *prior); err != nil {
			return DeliveryProof{}, err
		}
	}
	return proof, nil
}

func (s *queueData) recoveryCounts(input QueueInput, digest string, r receiverData) (DeliveryCounts, error) {
	var out DeliveryCounts
	expected, e1 := evidence.HashValue(input.summary)
	actual, e2 := evidence.HashValue(s.Source)
	if e1 != nil || e2 != nil || actual != expected || s.At.Before(input.summary.KnownAt) {
		return out, errQueueState
	}
	used := map[string]bool{}
	for _, original := range input.items {
		item := s.find(original.Assignment.ItemID)
		if item == nil || item.WorkspaceRef != digest || !s.At.Before(item.Until) {
			return out, errQueueState
		}
		row, err := s.transferProof(*item, original, r)
		if err != nil || item.ApprovalID != "" && !s.mayTransfer(item) {
			return out, errQueueState
		}
		if item.ApprovalID != "" {
			used[item.ApprovalID] = true
		}
		switch row.State {
		case "approved", "reserved":
			out.Pending++
		case "awaiting_reconciliation":
			out.Recorded++
		case "delivered", "owner_accepted":
			out.Confirmed++
		case "backlog", "pending_approval":
			out.Approval++
		case "hold_evidence":
			out.Evidence++
		case "hold_ownership":
			out.Ownership++
		default:
			return out, errQueueState
		}
	}
	if len(used) != len(s.Grants) || len(s.Outbox) > 2*len(input.items) {
		return out, errQueueState
	}
	return out, nil
}

type deliveryEntry struct {
	Handoff  Handoff
	Request  sendBatch
	Receiver receipt
}

// Reconstruct the exact previously retained prefix from today's stores.
// A pending reservation may gain a receiver record, and that record may
// gain a local acknowledgement. Neither direction is reversible. Order is
// by immutable reservation, independent of receiver map order.
func (s *queueData) deliverySeal(registration string, r receiverData, at DeliveryPosition) (string, error) {
	if !validTime(at.At) || at.At.After(s.At) || at.Events < 1 || at.Events > len(s.History) || len(at.Steps) > len(s.Outbox) {
		return "", errQueueState
	}
	history := s.History[:at.Events]
	if history[len(history)-1].At.After(at.At) {
		return "", errQueueState
	}
	entries := make([]deliveryEntry, 0, len(at.Steps))
	for i, step := range at.Steps {
		h := s.Outbox[i]
		request, ok := s.Requests[h.RequestID]
		if !ok || !slices.Contains(request.Deliveries, h.ID) || s.find(h.ItemID) == nil || h.QueuedAt.After(at.At) {
			return "", errQueueState
		}
		// Decisions are separate events in the prefix. Do not project a
		// later callback onto the original transfer.
		h.Reply, h.RepliedAt = "", time.Time{}
		var observed receipt
		if step != sendPending {
			observed, ok = r.Receipts[h.ID]
			if !ok || observed.At.After(at.At) {
				return "", errQueueState
			}
		}
		switch step {
		case sendPending, receiverOnly:
			h.ReceiptID, h.ReceivedAt, h.DueAt = "", time.Time{}, time.Time{}
		case confirmedReceipt:
			if h.ReceiptID == "" || h.ReceiptID != observed.ID || !h.DueAt.Equal(h.ReceivedAt.Add(replyWindow)) {
				return "", errQueueState
			}
		default:
			return "", errQueueState
		}
		entries = append(entries, deliveryEntry{h, request, observed})
	}
	return evidence.HashValue(struct {
		Schema, Registration string
		Source               *SourceSummary
		Grants               map[string]grantRecord
		Position             DeliveryPosition
		History              []QueueEvent
		Entries              []deliveryEntry
	}{"catchclaw.synthetic-ticket-continuity/v1", registration, s.Source, s.Grants, at, history, entries})
}
