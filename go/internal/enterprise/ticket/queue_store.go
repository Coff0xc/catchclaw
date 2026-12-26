package ticket

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	queueSchema    = "catchclaw.synthetic-ticket-queue/v1"
	receiverSchema = "catchclaw.synthetic-ticket-receiver/v1"
)

var (
	errQueueState = errors.New("missing or inconsistent synthetic queue or receiver")
	errInactive   = errors.New("handoff is paused, retired, expired or unauthorized")
)

// The private operator log is never part of the receiver payload.
type QueueEvent struct {
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`
	ItemID     string    `json:"item_id,omitempty"`
	ApprovalID string    `json:"approval_id,omitempty"`
	DeliveryID string    `json:"delivery_id,omitempty"`
	Recipient  string    `json:"recipient,omitempty"`
}

type ApprovalRecord struct {
	ID        string    `json:"approval_id"`
	Approver  string    `json:"approver,omitempty"`
	Digest    string    `json:"digest,omitempty"`
	IssuedAt  time.Time `json:"issued_at,omitzero"`
	Until     time.Time `json:"until,omitzero"`
	RevokedAt time.Time `json:"revoked_at,omitzero"`
}

// QueueView is operator-only. Ticket status, independently observed business
// results and local transfer counts have separate fields.
type QueueView struct {
	Schema    string           `json:"schema"`
	Scope     catalog.Scope    `json:"scope"`
	At        time.Time        `json:"at,omitzero"`
	Paused    bool             `json:"paused"`
	Retired   bool             `json:"retired"`
	Transfers int              `json:"receiver_transfers"`
	Recorded  int              `json:"recorded_receipts"`
	Approvals []ApprovalRecord `json:"approvals,omitempty"`
	Source    *SourceSummary   `json:"latest_review,omitempty"`
	Items     []QueueItem      `json:"items"`
	Outbox    []Handoff        `json:"outbox"`
	History   []QueueEvent     `json:"history"`
}

type grantRecord struct {
	Approval  QueueApproval
	Digest    string
	RevokedAt time.Time
}

type queueData struct {
	QueueView
	Instance  string
	Directory Directory
	Grants    map[string]grantRecord
	Requests  map[string]sendBatch
}

// Queue serializes local operations. The two files use separate transactions
// so tests can stop on either side of a durable receiver acknowledgment.
type Queue struct {
	mu              sync.Mutex
	local, receiver *bolt.DB
}

func CreateQueue(dir string, d Directory) (*Queue, error) {
	if !d.valid() || dir == "" {
		return nil, ErrScope
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, errors.New("choose a new directory for this queue")
	}
	return openQueue(dir, &d)
}

func OpenQueue(dir string) (*Queue, error) { return openQueue(dir, nil) }

func openQueue(dir string, create *Directory) (*Queue, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errQueueState
	}
	open := func(name string) (*bolt.DB, error) {
		options := &bolt.Options{Timeout: 3 * time.Second}
		options.OpenFile = func(name string, flags int, mode os.FileMode) (*os.File, error) {
			if create != nil {
				return os.OpenFile(name, flags|os.O_CREATE|os.O_EXCL, mode)
			}
			info, err := os.Lstat(name)
			if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				return nil, errQueueState
			}
			return os.OpenFile(name, flags&^os.O_CREATE, mode)
		}
		return bolt.Open(filepath.Join(dir, name), 0600, options)
	}
	q := &Queue{}
	q.local, err = open("outbox.db")
	if err != nil {
		return nil, errQueueState
	}
	q.receiver, err = open("receiver.db")
	if err != nil {
		_ = q.local.Close()
		return nil, errQueueState
	}
	if create != nil {
		id := rand.Text()
		s := queueData{Instance: id, Directory: *create, Grants: map[string]grantRecord{}, Requests: map[string]sendBatch{},
			QueueView: QueueView{Schema: queueSchema, Scope: create.Scope, Items: []QueueItem{}, Outbox: []Handoff{}, History: []QueueEvent{}}}
		err = putQueue(q.receiver, receiverSchema, receiverData{Instance: id, Receipts: map[string]receipt{}}, true)
		if err == nil {
			err = putQueue(q.local, queueSchema, s, true)
		}
	}
	if err == nil {
		_, _, err = q.load()
	}
	if err != nil {
		_ = q.Close()
		return nil, err
	}
	return q, nil
}

func (q *Queue) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return errors.Join(q.receiver.Close(), q.local.Close())
}

func putQueue(db *bolt.DB, name string, v any, create bool) error {
	return db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(name))
		if create {
			if k, _ := tx.Cursor().First(); k != nil {
				return errQueueState
			}
			var err error
			b, err = tx.CreateBucket([]byte(name))
			if err != nil {
				return err
			}
		}
		return putData(b, v)
	})
}

func putData(b *bolt.Bucket, v any) error {
	if b == nil {
		return errQueueState
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := b.Put([]byte("data"), raw); err != nil {
		return err
	}
	return b.Put([]byte("checksum"), []byte(evidence.HashBytes(raw)))
}

func getData(b *bolt.Bucket, v any) error {
	if b == nil {
		return errQueueState
	}
	data := b.Get([]byte("data"))
	if !bytes.Equal(b.Get([]byte("checksum")), []byte(evidence.HashBytes(data))) || json.Unmarshal(data, v) != nil {
		return errQueueState
	}
	return nil
}

func readQueue(db *bolt.DB, name string, v any) error {
	return db.View(func(tx *bolt.Tx) error { return getData(tx.Bucket([]byte(name)), v) })
}

func (q *Queue) load() (queueData, receiverData, error) {
	var s queueData
	var r receiverData
	if readQueue(q.local, queueSchema, &s) != nil || readQueue(q.receiver, receiverSchema, &r) != nil ||
		s.Schema != queueSchema || !s.Directory.valid() || s.Directory.Scope != s.Scope || s.Instance == "" || s.Instance != r.Instance ||
		s.Grants == nil || s.Requests == nil || len(s.Requests) > 512 || r.Receipts == nil || len(s.Items) > maxQueueItems || len(s.Outbox) > 2*maxQueueItems {
		return queueData{}, receiverData{}, errQueueState
	}
	s.Transfers, s.Recorded = len(r.Receipts), 0
	matched := 0
	for _, h := range s.Outbox {
		rec, found := r.Receipts[h.ID]
		if !found {
			if h.ReceiptID != "" {
				return queueData{}, receiverData{}, errQueueState
			}
			continue
		}
		if rec.Message != h.Message || rec.At.Before(h.QueuedAt) || rec.At.After(s.At) || !evidence.IsHash(rec.ID) ||
			h.ReceiptID != "" && (h.ReceiptID != rec.ID || !h.ReceivedAt.Equal(rec.At)) {
			return queueData{}, receiverData{}, errQueueState
		}
		matched++
		if h.ReceiptID != "" {
			s.Recorded++
		}
	}
	if matched != s.Transfers {
		return queueData{}, receiverData{}, errQueueState
	}
	return s, r, nil
}

func (q *Queue) View() (QueueView, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	s, _, err := q.load()
	if err != nil {
		return QueueView{}, err
	}
	for _, id := range slices.Sorted(maps.Keys(s.Grants)) {
		g := s.Grants[id]
		s.Approvals = append(s.Approvals, ApprovalRecord{ID: id, Approver: g.Approval.Approver, Digest: g.Digest, IssuedAt: g.Approval.IssuedAt, Until: g.Approval.Until, RevokedAt: g.RevokedAt})
	}
	return s.QueueView, nil
}

// All mutations start with an isolated copy. Only already observed receiver
// receipts can be reconciled here. No dispatch is implicit on restart.
func (q *Queue) update(now time.Time, fn func(*queueData) error) error {
	s, r, err := q.load()
	if err != nil {
		return err
	}
	if !validTime(now) || now.Before(s.At) {
		return errors.New("expected a nondecreasing synthetic UTC clock")
	}
	if s.Retired {
		return errInactive
	}
	s.At = now
	if err := s.reconcile(r); err != nil {
		return err
	}
	if err := fn(&s); err != nil {
		return err
	}
	if len(s.History) > 2048 || len(s.Items) > maxQueueItems {
		return errors.New("start a separate bounded exercise")
	}
	return putQueue(q.local, queueSchema, s, false)
}

func (s *queueData) log(kind string, item *QueueItem) {
	e := QueueEvent{At: s.At, Kind: kind}
	if item != nil {
		e.ItemID, e.ApprovalID, e.DeliveryID, e.Recipient = item.Assignment.ItemID, item.ApprovalID, item.DeliveryID, item.Recipient
	}
	s.History = append(s.History, e)
}
