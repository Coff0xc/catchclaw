package ticket

import (
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// LocalComparison deliberately omits the operator's queue, history, principal
// names, approval documents and all unrelated work. It never amends Report.
type LocalComparison struct {
	State string          `json:"state"`
	At    time.Time       `json:"queue_at,omitzero"`
	Rows  []LocalTransfer `json:"rows,omitempty"`
}

type LocalTransfer struct {
	Deployment string    `json:"deployment_id"`
	State      string    `json:"state"`
	To         string    `json:"recipient_role,omitempty"`
	Receipt    string    `json:"receipt_ref,omitempty"`
	ReceivedAt time.Time `json:"received_at,omitzero"`
	Historical int       `json:"prior_receipts,omitempty"`
}

// Compare uses an independently reconciled current workspace report. A row
// which changed can never inherit its previous transfer, but the neighboring
// deployments can still be checked. A new export requires the entire batch.
func (w *WorkspaceQueue) Compare(exchange []byte, current Report) (LocalComparison, *WorkspaceHandoff) {
	if current.Binding == nil || current.External.State == "blocked" {
		return LocalComparison{State: "blocked"}, nil
	}
	if w == nil || w.dir == "" {
		return LocalComparison{State: "unregistered"}, nil
	}
	if *current.Binding != w.original.summary.Ticket {
		return LocalComparison{State: "hold_plan"}, nil
	}
	digest, err := evidence.HashJSON(exchange)
	if err != nil || digest != w.reference.ExchangeRef || current.External.State != "done" {
		return LocalComparison{State: "different_exchange"}, nil
	}
	p, err := PrepareInput(exchange, current, w.directory)
	if err != nil || len(p.items) != len(w.original.items) {
		return LocalComparison{State: "blocked"}, nil
	}
	s, receiver, err := w.readPair(false)
	if err != nil {
		return LocalComparison{State: "unavailable"}, nil
	}
	out := LocalComparison{State: "matched", At: s.At}
	for index, item := range p.items {
		row := LocalTransfer{Deployment: item.Assignment.DeploymentID, State: item.Status}
		if item.Assignment.ItemID != w.reference.Items[index] {
			out.State = "changed"
			if item.Status != "hold_plan" && item.Status != "hold_evidence" {
				row.State = "different_evidence"
			}
		} else {
			live := s.find(item.Assignment.ItemID)
			switch {
			case live == nil && slices.ContainsFunc(s.Items, func(old QueueItem) bool {
				return old.Review.CaseID == item.Review.CaseID && old.Status != "superseded"
			}):
				row.State = "different_evidence"
				out.State = "changed"
			case live == nil:
				if item.Status == "backlog" {
					row.State = "ready"
				}
			case live.WorkspaceRef != w.digest:
				row.State = "unlinked"
				out.State = "changed"
			default:
				row, err = s.transferProof(*live, item, receiver)
				if err != nil {
					return LocalComparison{State: "unavailable"}, nil
				}
				switch row.State {
				case "expired", "revoked", "superseded", "withdrawn":
					out.State = "changed"
				}
			}
		}
		out.Rows = append(out.Rows, row)
	}
	switch {
	case s.Retired:
		out.State = "retired"
	case s.Paused:
		out.State = "paused"
	case !s.At.Before(p.items[0].Until):
		out.State = "expired"
	}
	if out.State != "matched" {
		return out, nil
	}
	result := w.reference
	result.Items = slices.Clone(result.Items)
	return out, &result
}

// Only operational fields may differ from the original prepared item.
func samePreparation(live, original QueueItem) bool {
	live.Status = original.Status
	live.ApprovalID, live.Recipient, live.DeliveryID, live.WorkspaceRef = "", "", "", ""
	live.Review.Next = original.Review.Next
	actual, err := evidence.HashValue(live)
	expected, err2 := evidence.HashValue(original)
	return err == nil && err2 == nil && actual == expected
}

func (s *queueData) transferProof(item, expected QueueItem, receiver receiverData) (LocalTransfer, error) {
	row := LocalTransfer{Deployment: item.Assignment.DeploymentID, State: item.Status}
	if !samePreparation(item, expected) {
		return row, errQueueState
	}
	if item.ApprovalID == "" {
		switch item.Status {
		case "backlog", "pending_approval", "hold_evidence", "hold_ownership", "superseded", "expired", "withdrawn":
			if item.DeliveryID == "" && item.Recipient == "" && !slices.ContainsFunc(s.Outbox, func(h Handoff) bool {
				return h.ItemID == item.Assignment.ItemID
			}) {
				return row, nil
			}
		}
		return row, errQueueState
	}
	switch item.Status {
	case "approved":
		if item.DeliveryID != "" || item.Recipient != item.Assignment.Owner && item.Recipient != item.Assignment.Backup {
			return row, errQueueState
		}
	case "reserved", "delivered", "owner_accepted":
		if item.DeliveryID == "" {
			return row, errQueueState
		}
	case "hold_ownership", "superseded", "expired", "revoked", "withdrawn":
	default:
		return row, errQueueState
	}
	grant, ok := s.Grants[item.ApprovalID]
	a := grant.Approval
	digest, err := evidence.HashValue(a)
	if !ok || err != nil || digest != grant.Digest || digest != s.Directory.Approvals[item.ApprovalID] ||
		a.ID != item.ApprovalID || a.Scope != s.Scope || a.Binding != item.Binding || a.IssuedAt.Before(item.KnownAt) ||
		a.Until.After(item.Until) || s.At.Before(a.IssuedAt) || !slices.Contains(a.Assignments, item.Assignment) {
		return row, errQueueState
	}
	switch {
	case !grant.RevokedAt.IsZero():
		row.State = "revoked"
	case !s.At.Before(a.Until) || !s.At.Before(item.Until):
		row.State = "expired"
	case s.Retired:
		row.State = "retired"
	case s.Paused:
		row.State = "paused"
	}
	active := !s.Paused && !s.Retired && row.State != "revoked" && row.State != "expired" && row.State != "superseded" && row.State != "withdrawn"
	current := false
	for _, h := range s.Outbox {
		if h.ItemID != item.Assignment.ItemID {
			continue
		}
		rec, seen := receiver.Receipts[h.ID]
		if !s.validTransfer(item, h, grant, rec, seen) {
			return row, errQueueState
		}
		selected := h.ID == item.DeliveryID
		if selected {
			if current || h.Recipient != item.Recipient {
				return row, errQueueState
			}
			current = true
		}
		if !selected || !active || h.Reply != "" && h.Reply != "accept" {
			if h.ReceiptID != "" {
				row.Historical++
			}
			continue
		}
		if h.ReceiptID == "" {
			if item.Status != "reserved" {
				return row, errQueueState
			}
			if seen {
				row.State = "awaiting_reconciliation"
			}
			continue
		}
		if item.Status != "delivered" && item.Status != "owner_accepted" || (h.Reply == "accept") != (item.Status == "owner_accepted") {
			return row, errQueueState
		}
		row.Receipt, row.ReceivedAt = h.ReceiptID, h.ReceivedAt
		row.To = "owner"
		if h.Recipient == item.Assignment.Backup {
			row.To = "backup"
		}
	}
	if item.DeliveryID != "" && !current || active && (row.State == "delivered" || row.State == "owner_accepted") && row.Receipt == "" {
		return row, errQueueState
	}
	return row, nil
}

// Delivery and receipt digests are consistency checks against both pinned
// stores, never authenticity claims about a document supplied by a browser.
func (s *queueData) validTransfer(item QueueItem, h Handoff, grant grantRecord, rec receipt, seen bool) bool {
	expected, err := deliveryReference(s.Instance, h.ItemID, item.ApprovalID, h.Recipient)
	if err != nil || h.ID != expected || h.Recipient != item.Assignment.Owner && h.Recipient != item.Assignment.Backup ||
		h.QueuedAt.Before(grant.Approval.IssuedAt) || !h.QueuedAt.Before(grant.Approval.Until) || h.QueuedAt.After(s.At) ||
		!slices.Contains(s.Requests[h.RequestID].Deliveries, h.ID) {
		return false
	}
	if !seen {
		return h.ReceiptID == "" && h.ReceivedAt.IsZero()
	}
	id, err := receiptReference(s.Instance, h.Message, rec.At)
	return err == nil && rec.Message == h.Message && rec.ID == id && !rec.At.Before(h.QueuedAt) && !rec.At.After(s.At) &&
		(h.ReceiptID == "" || h.ReceiptID == rec.ID && h.ReceivedAt.Equal(rec.At)) && rec.At.Before(grant.Approval.Until) &&
		(grant.RevokedAt.IsZero() || !rec.At.After(grant.RevokedAt))
}
