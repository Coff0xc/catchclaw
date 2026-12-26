package dispatch

import (
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Nomination is the host's single selected, healthy participant. The host
// assigns a strictly greater term on every change, including a renewal.
type Nomination struct {
	Worker      string
	Scope       Scope
	Term, Grant uint64
	Healthy     bool
	From, Until time.Time
}

// Supervisor supplies an independent local decision and trusted UTC clock.
// It must be safe to call inside a transaction and must not enter dispatch.
type Supervisor func() (Nomination, time.Time)

// Worker is bound to one nomination. A standby obtains a new handle on
// takeover. Saving or copying the old handle does not extend the lease.
type Worker struct {
	host  *Failover
	owner Nomination
}

var errFenced = errors.New("dispatch requires a current healthy same-scope leader")

func (f *Failover) selectOwner(worker string, grant uint64, floor time.Time) (Nomination, time.Time, error) {
	n, now := f.supervise()
	now, n.From, n.Until = now.UTC(), n.From.UTC(), n.Until.UTC()
	if !ingest.EvidenceReference(worker) || n.Worker != worker || !n.Healthy || n.Scope != f.driver.scope ||
		n.Term == 0 || n.Grant != grant || now.IsZero() || now.Before(floor) || n.From.IsZero() ||
		now.Before(n.From) || !now.Before(n.Until) || n.Until.Sub(n.From) > time.Minute {
		return Nomination{}, time.Time{}, errFenced
	}
	return n, now, nil
}

// Acquire reconciles the committed state and any uncommitted intent before
// transferring execution rights. Restart never resurrects the previous term.
func (f *Failover) Acquire(worker string) (*Worker, Handoff, error) {
	w := &Worker{host: f}
	var h Handoff
	err := f.db.Update(func(tx *bolt.Tx) error {
		c, s, err := f.load(tx)
		if err != nil {
			return err
		}
		n, now, err := f.selectOwner(worker, s.Grant, c.Observed)
		if err != nil || n.Term <= c.Term {
			return errFenced
		}
		w.owner = n
		c.Active, c.Term, c.Released = n, n.Term, false
		h = c.handoff(s)
		confirmed, end, err := f.selectOwner(worker, s.Grant, now)
		if err != nil || confirmed != n {
			return errFenced
		}
		c.Observed = end
		return saveCoordination(tx, c)
	})
	if err != nil {
		return nil, Handoff{}, err
	}
	return w, h, nil
}

type operation func(*bolt.Tx, *coordination, state, time.Time) error

// The election, write and final lease check all use the same writer. A
// rejected final check rolls back the journal, queue, request and checkpoint.
func (w *Worker) transact(deadline time.Time, fn operation) error {
	f := w.host
	return f.db.Update(func(tx *bolt.Tx) error {
		c, s, err := f.load(tx)
		if err != nil {
			return err
		}
		if c.Released || c.Active != w.owner || c.Term != w.owner.Term || s.Grant != w.owner.Grant {
			return errFenced
		}
		n, now, err := f.selectOwner(w.owner.Worker, s.Grant, c.Observed)
		if err != nil || n != w.owner {
			return errFenced
		}
		if err := fn(tx, &c, s, now); err != nil {
			return err
		}
		n, end, err := f.selectOwner(w.owner.Worker, s.Grant, now)
		if err != nil || n != w.owner || (!deadline.IsZero() && !end.Before(deadline)) {
			return errFenced
		}
		c.Observed = end
		return saveCoordination(tx, c)
	})
}

func (w *Worker) Reconcile() (Handoff, error) {
	var h Handoff
	err := w.transact(time.Time{}, func(_ *bolt.Tx, c *coordination, s state, _ time.Time) error {
		h = c.handoff(s)
		return nil
	})
	if err != nil {
		return Handoff{}, err
	}
	return h, nil
}

func (w *Worker) Release() error {
	return w.transact(time.Time{}, func(_ *bolt.Tx, c *coordination, _ state, _ time.Time) error {
		c.Released = true
		return nil
	})
}

// AttemptRecord retains opaque identity and a command digest. A pending
// receipt's source export stays with the caller until the actual commit.
type AttemptRecord struct {
	RequestID, Digest, StartedBy, CompletedBy string
	Serial, StartedTerm, CompletedTerm        uint64
	At                                        time.Time
}

// Attempt contains an isolated candidate. Only Commit can publish it.
type Attempt struct {
	worker   *Worker
	request  AttemptRecord
	deadline time.Time
	raw      []byte
	events   []Event
}

func (w *Worker) Prepare(c Command) (*Attempt, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	return w.prepare(c)
}

func (w *Worker) Apply(c Command) (Snapshot, error) {
	p, err := w.Prepare(c)
	if err != nil {
		return Snapshot{}, err
	}
	return p.Commit()
}

// PrepareTick gives a timer delivery the same durable retry key as an
// operator command. A disabled timer cannot reserve a new request.
func (w *Worker) PrepareTick(id string) (*Attempt, error) {
	return w.prepare(Command{RequestID: id})
}

func (w *Worker) prepare(cmd Command) (*Attempt, error) {
	if !ingest.EvidenceReference(cmd.RequestID) {
		return nil, errors.New("supervised dispatch requires a request ID")
	}
	hash, err := evidence.HashValue(cmd)
	if err != nil {
		return nil, err
	}
	p := &Attempt{worker: w, request: AttemptRecord{RequestID: cmd.RequestID, Digest: hash}}
	err = w.transact(time.Time{}, func(tx *bolt.Tx, c *coordination, s state, now time.Time) error {
		if (!s.Authorized && cmd.Action != "resume") || !s.currentGrant(cmd) {
			return errors.New("dispatch source authorization changed")
		}
		if prior := tx.Bucket(requestBucket).Get([]byte(cmd.RequestID)); prior != nil {
			if string(prior) != hash {
				return errors.New("request ID already refers to a different command")
			}
			return nil
		}
		if cmd.Action == "" && (!s.Enabled || s.NextAt.After(now)) {
			return errors.New("no authorized window is due")
		}
		if c.Pending.Serial == 0 {
			c.Serial++
			if c.Serial == 0 {
				return errInconsistent
			}
			c.Pending = AttemptRecord{RequestID: cmd.RequestID, Digest: hash, Serial: c.Serial, StartedTerm: c.Term, StartedBy: w.owner.Worker, At: now}
		} else if c.Pending.RequestID != cmd.RequestID || c.Pending.Digest != hash {
			return errors.New("reconcile the pending dispatch first")
		}
		p.request = c.Pending
		p.deadline = c.Pending.At.Add(receiptLifetime)
		if cmd.Action == ArchiveReceipt {
			if past := s.pastCheck(cmd); past != nil && past.Task.ExpiresAt.Before(p.deadline) {
				p.deadline = past.Task.ExpiresAt
			}
		} else if cmd.Receipt != nil {
			for _, task := range s.Tasks {
				if task.ID == cmd.Receipt.TaskID && task.ExpiresAt.Before(p.deadline) {
					p.deadline = task.ExpiresAt
				}
			}
		}
		if !now.Before(p.deadline) {
			return errors.New("pending check expired")
		}
		// Reproduce the original task IDs and timer windows across terms.
		previous := s.Sequence
		e := Engine{driver: w.host.driver}
		if err := e.advance(&s, cmd, c.Pending.At); err != nil {
			return err
		}
		raw, events, err := s.candidate(previous)
		p.raw, p.events = raw, events
		return err
	})
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Attempt) Commit() (Snapshot, error) {
	var out Snapshot
	w, r := p.worker, p.request
	err := w.transact(p.deadline, func(tx *bolt.Tx, c *coordination, s state, _ time.Time) error {
		if prior := tx.Bucket(requestBucket).Get([]byte(r.RequestID)); prior != nil {
			if string(prior) != r.Digest {
				return errInconsistent
			}
			out = s.public()
			return nil
		}
		if r.Serial == 0 || c.Pending != r {
			return errors.New("dispatch attempt is no longer pending")
		}
		if err := writeDispatch(tx, r.RequestID, r.Digest, p.raw, p.events, nil); err != nil {
			return err
		}
		if len(p.events) != 0 {
			e := Engine{driver: w.host.driver, raw: p.raw}
			next, err := e.decode()
			if err != nil {
				return err
			}
			s = next
		}
		head, err := w.host.checkpoint(tx, s)
		if err != nil {
			return err
		}
		c.Head, c.Last, c.Pending = head, r, AttemptRecord{}
		c.Last.CompletedTerm, c.Last.CompletedBy = c.Term, w.owner.Worker
		if s.Grant != w.owner.Grant {
			c.Active = Nomination{}
		}
		out = s.public()
		return nil
	})
	if err != nil {
		return Snapshot{}, err
	}
	return out, nil
}

// Cancel explicitly retires an uncommitted intent if its material is lost
// or no longer timely. The serial prevents an old candidate being reused.
func (w *Worker) Cancel(pending AttemptRecord) error {
	return w.transact(time.Time{}, func(tx *bolt.Tx, c *coordination, _ state, _ time.Time) error {
		if pending.Serial == 0 || pending != c.Pending || tx.Bucket(requestBucket).Get([]byte(pending.RequestID)) != nil {
			return errors.New("no matching uncommitted dispatch")
		}
		c.Canceled, c.Pending = pending, AttemptRecord{}
		return nil
	})
}
