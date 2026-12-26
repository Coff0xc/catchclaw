package ticket

import (
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const replyWindow = 30 * time.Second

// Message is the entire receiver payload. It conveys no case, deployment,
// workbench access, source document or change instruction.
type Message struct {
	ID        string `json:"delivery_id"`
	Recipient string `json:"recipient"`
}

type receipt struct {
	Message
	ID string    `json:"receipt_id"`
	At time.Time `json:"received_at"`
}

func deliveryReference(instance, itemID, approval, recipient string) (string, error) {
	return evidence.HashValue([4]string{instance, itemID, approval, recipient})
}

func receiptReference(instance string, m Message, now time.Time) (string, error) {
	return evidence.HashValue(struct {
		Instance string
		Envelope Message
		At       time.Time
	}{instance, m, now})
}

type receiverData struct {
	Instance string
	Receipts map[string]receipt
}

type Handoff struct {
	Message
	ItemID     string    `json:"item_id"`
	RequestID  string    `json:"request_id"`
	QueuedAt   time.Time `json:"queued_at"`
	ReceiptID  string    `json:"receipt_id,omitempty"`
	ReceivedAt time.Time `json:"received_at,omitzero"`
	DueAt      time.Time `json:"reply_due,omitzero"`
	Reply      string    `json:"reply,omitempty"`
	RepliedAt  time.Time `json:"replied_at,omitzero"`
}

type sendBatch struct {
	Limit      int
	Deliveries []string
}

func (s *queueData) delivery(id string) *Handoff {
	for i := range s.Outbox {
		if s.Outbox[i].ID == id {
			return &s.Outbox[i]
		}
	}
	return nil
}

// Record only a delivery, never an owner decision or a business outcome.
// A receipt observed before revocation must remain in the audit history.
func (s *queueData) reconcile(receiver receiverData) error {
	for i := range s.Outbox {
		h := &s.Outbox[i]
		r, found := receiver.Receipts[h.ID]
		if !found || h.ReceiptID != "" {
			continue
		}
		item := s.find(h.ItemID)
		if item == nil || item.Status != "reserved" || item.DeliveryID != h.ID || item.Recipient != h.Recipient {
			return errQueueState
		}
		h.ReceiptID, h.ReceivedAt, h.DueAt = r.ID, r.At, r.At.Add(replyWindow)
		s.Recorded++
		item.Status = "delivered"
		s.log(item.Status, item)
	}
	for i := range s.Items {
		item := &s.Items[i]
		switch item.Status {
		case "backlog", "pending_approval", "approved", "reserved", "delivered":
			if !s.At.Before(item.Until) || item.ApprovalID != "" && !s.At.Before(s.Grants[item.ApprovalID].Approval.Until) {
				item.Status = "expired"
				s.log(item.Status, item)
			}
		}
	}
	return nil
}

func (s *queueData) reserve(request string, limit int) (sendBatch, error) {
	if s.Paused {
		return sendBatch{}, errInactive
	}
	if old, ok := s.Requests[request]; ok {
		if old.Limit != limit {
			return sendBatch{}, errors.New("request batch size changed")
		}
		return old, nil
	}
	if len(s.Requests) >= 512 {
		return sendBatch{}, errors.New("request limit reached")
	}
	batch := sendBatch{Limit: limit}
	for i := range s.Items {
		item := &s.Items[i]
		if item.Status != "approved" || !s.mayTransfer(item) {
			continue
		}
		id, err := deliveryReference(s.Instance, item.Assignment.ItemID, item.ApprovalID, item.Recipient)
		if err != nil {
			return sendBatch{}, err
		}
		if s.delivery(id) != nil {
			return sendBatch{}, errQueueState
		}
		item.DeliveryID, item.Status = id, "reserved"
		s.Outbox = append(s.Outbox, Handoff{Message: Message{ID: id, Recipient: item.Recipient}, RequestID: request, ItemID: item.Assignment.ItemID, QueuedAt: s.At})
		batch.Deliveries = append(batch.Deliveries, id)
		s.log(item.Status, item)
		if len(batch.Deliveries) == limit {
			break
		}
	}
	s.Requests[request] = batch
	return batch, nil
}

// Send reserves a bounded, immutable selection before touching the independent
// receiver. Reuse request to recover it. "before" and "after" intentionally
// return at the two durable boundaries for the local interruption exercise.
func (q *Queue) Send(now time.Time, request string, limit int, stop string) error {
	if !refs(request) || limit < 1 || limit > MaxBatch || (stop != "" && stop != "before" && stop != "after") {
		return errors.New("expected a bounded request and optional before or after interruption")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	var batch sendBatch
	err := q.update(now, func(s *queueData) error {
		var err error
		batch, err = s.reserve(request, limit)
		return err
	})
	if err != nil || stop == "before" {
		return err
	}
	for _, id := range batch.Deliveries {
		s, _, err := q.load()
		if err != nil {
			return err
		}
		h := s.delivery(id)
		if h == nil || h.RequestID != request {
			return errQueueState
		}
		if h.ReceiptID != "" {
			continue
		}
		item := s.find(h.ItemID)
		if item == nil || item.Status != "reserved" || item.DeliveryID != id || item.Recipient != h.Recipient || !s.mayTransfer(item) {
			continue
		}
		if err := acceptMessage(q.receiver, s.Instance, h.Message, now); err != nil {
			return err
		}
		if stop == "after" {
			return nil
		}
		if err := q.update(now, func(*queueData) error { return nil }); err != nil {
			return err
		}
	}
	return nil
}

// The receiver persists its own idempotency key before returning. It never
// has to inspect workbench evidence or the sender's approval record.
func acceptMessage(db *bolt.DB, instance string, m Message, now time.Time) error {
	return db.Update(func(tx *bolt.Tx) error {
		var r receiverData
		b := tx.Bucket([]byte(receiverSchema))
		if getData(b, &r) != nil || r.Instance != instance || r.Receipts == nil || !evidence.IsHash(m.ID) || !refs(m.Recipient) || !validTime(now) {
			return errQueueState
		}
		if prior, ok := r.Receipts[m.ID]; ok {
			if prior.Message != m {
				return errQueueState
			}
			return nil
		}
		digest, err := receiptReference(r.Instance, m, now)
		if err != nil {
			return err
		}
		r.Receipts[m.ID] = receipt{Message: m, ID: digest, At: now}
		return putData(b, r)
	})
}

func (q *Queue) Callback(now time.Time, delivery, recipient, reply string) error {
	if reply != "accept" && reply != "reject" && reply != "absent" {
		return errors.New("unknown synthetic owner response")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.update(now, func(s *queueData) error {
		h := s.delivery(delivery)
		if h == nil || h.ReceiptID == "" || h.Recipient != recipient {
			return ErrScope
		}
		if h.Reply == reply {
			return nil
		}
		i := s.find(h.ItemID)
		if h.Reply != "" || !now.Before(h.DueAt) || i == nil || i.DeliveryID != h.ID || i.Status != "delivered" || !s.mayTransfer(i) {
			return errInactive
		}
		s.reply(i, h, reply)
		return nil
	})
}

func (s *queueData) reply(item *QueueItem, h *Handoff, reply string) {
	h.Reply, h.RepliedAt = reply, s.At
	s.log(reply, item)
	switch {
	case reply == "accept":
		item.Status = "owner_accepted"
	case item.Recipient == item.Assignment.Owner:
		item.Recipient, item.DeliveryID, item.Status = item.Assignment.Backup, "", "approved"
		s.log("fallback", item)
	default:
		item.Status = "hold_ownership"
		s.log(item.Status, item)
	}
}
