package dispatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var (
	failoverBucket  = []byte("dispatch/failover/v1")
	errInconsistent = errors.New("dispatch coordination evidence missing or inconsistent")
)

// Failover owns a dedicated synthetic database. It never wraps an Engine
// held by a workbench or exposes the underlying single-writer entry points.
type Failover struct {
	db        *bolt.DB
	driver    *ingressSource
	supervise Supervisor
}

// Checkpoint binds the entire journal and request index, not just the event
// tail visible on Snapshot. The full scan is deliberate for this small drill.
type Checkpoint struct {
	Cutoffs                        Cutoffs
	Sequence                       uint64
	State, Tasks, Events, Requests string
}

// Handoff is read from a verified transaction. Snapshot is redacted and
// only a pending authorization command is shown while source authorization is revoked.
type Handoff struct {
	Snapshot                Snapshot
	Checkpoint              Checkpoint
	Pending, Last, Canceled AttemptRecord
}

type coordination struct {
	Term                    uint64
	Active                  Nomination
	Released                bool
	Observed                time.Time
	Serial                  uint64
	Pending, Last, Canceled AttemptRecord
	Head                    Checkpoint
}

func (c *coordination) handoff(s state) Handoff {
	h := Handoff{Snapshot: s.public(), Pending: c.Pending}
	if s.Authorized {
		h.Checkpoint, h.Last, h.Canceled = c.Head, c.Last, c.Canceled
	}
	return h
}

// CreateFailover starts a separate exercise on a new database. Never enroll
// an existing single-writer or host-owned queue implicitly.
func CreateFailover(path string, material []byte, supervise Supervisor) (*Failover, error) {
	return openFailover(path, material, supervise, true)
}

// OpenFailover resumes an existing exercise. Missing evidence is an error.
func OpenFailover(path string, material []byte, supervise Supervisor) (*Failover, error) {
	return openFailover(path, material, supervise, false)
}

func openFailover(path string, material []byte, supervise Supervisor, create bool) (*Failover, error) {
	if path == "" || supervise == nil {
		return nil, errors.New("dedicated dispatch file and supervisor required")
	}
	e, err := Open("", material)
	if err != nil {
		return nil, err
	}
	// Avoid creating a replacement for missing evidence on restart or
	// initializing an empty file belonging to another application.
	options := &bolt.Options{Timeout: 2 * time.Second}
	options.OpenFile = func(name string, flags int, mode os.FileMode) (*os.File, error) {
		if create {
			return os.OpenFile(name, flags|os.O_CREATE|os.O_EXCL, mode)
		}
		file, err := os.OpenFile(name, flags&^os.O_CREATE, mode)
		if err != nil {
			return nil, err
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			_ = file.Close()
			return nil, errInconsistent
		}
		return file, nil
	}
	db, err := bolt.Open(path, 0o600, options)
	if err != nil {
		return nil, err
	}
	f := &Failover{db: db, driver: e.driver, supervise: supervise}
	if create {
		err = db.Update(func(tx *bolt.Tx) error {
			if err := e.initialize(tx); err != nil {
				return err
			}
			if _, err := tx.CreateBucket(failoverBucket); err != nil {
				return err
			}
			// A distinct identity also keeps older single-writer binaries
			// from opening a protected file after a lost coordination bucket.
			if err := tx.Bucket(metaBucket).Put(identityKey, f.identity()); err != nil {
				return err
			}
			s, err := e.decode()
			if err != nil {
				return err
			}
			head, err := f.checkpoint(tx, s)
			if err != nil {
				return err
			}
			return saveCoordination(tx, coordination{Head: head})
		})
	} else {
		err = db.View(func(tx *bolt.Tx) error {
			_, _, err := f.load(tx)
			return err
		})
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return f, nil
}

func (f *Failover) identity() []byte { return []byte("supervised/v1/" + f.driver.identity) }

func (f *Failover) Close() error { return f.db.Close() }

// Exit removes protection only after an explicit release with no pending
// command and the timer disabled. Close the file before calling Open.
func (f *Failover) Exit() error {
	return f.db.Update(func(tx *bolt.Tx) error {
		c, s, err := f.load(tx)
		if err != nil {
			return err
		}
		if !c.Released || c.Active.Term == 0 || c.Pending.Serial != 0 || s.Enabled {
			return errors.New("settle pending work, pause the timer and release the leader first")
		}
		n, _, err := f.selectOwner(c.Active.Worker, s.Grant, c.Observed)
		if err != nil || n != c.Active {
			return errFenced
		}
		if err := tx.Bucket(metaBucket).Delete(failoverBucket); err != nil {
			return err
		}
		if err := tx.Bucket(metaBucket).Put(identityKey, []byte(f.driver.identity)); err != nil {
			return err
		}
		if err := tx.DeleteBucket(failoverBucket); err != nil {
			return err
		}
		n, _, err = f.selectOwner(c.Active.Worker, s.Grant, c.Observed)
		if err != nil || n != c.Active {
			return errFenced
		}
		return nil
	})
}

func saveCoordination(tx *bolt.Tx, c coordination) error {
	b := tx.Bucket(failoverBucket)
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := b.Put(stateKey, raw); err != nil {
		return err
	}
	// Anchor the fencing state separately from its own bucket.
	return tx.Bucket(metaBucket).Put(failoverBucket, []byte(evidence.HashBytes(raw)))
}

func (f *Failover) load(tx *bolt.Tx) (coordination, state, error) {
	var c coordination
	b, meta := tx.Bucket(failoverBucket), tx.Bucket(metaBucket)
	if b == nil || meta == nil || !bytes.Equal(meta.Get(identityKey), f.identity()) ||
		tx.Bucket(journalBucket) == nil || tx.Bucket(requestBucket) == nil {
		return c, state{}, errInconsistent
	}
	raw := b.Get(stateKey)
	if !bytes.Equal(meta.Get(failoverBucket), []byte(evidence.HashBytes(raw))) || json.Unmarshal(raw, &c) != nil {
		return c, state{}, errInconsistent
	}
	e := Engine{driver: f.driver, raw: meta.Get(stateKey)}
	s, err := e.decode()
	if err != nil {
		return c, state{}, errInconsistent
	}
	head, err := f.checkpoint(tx, s)
	if err != nil || head != c.Head || !bytes.Equal(meta.Get(checksumKey), []byte(head.State)) {
		return c, state{}, errInconsistent
	}
	return c, s, nil
}

func (f *Failover) checkpoint(tx *bolt.Tx, s state) (Checkpoint, error) {
	cut := f.driver.times
	cut.Discovery, cut.Repair, cut.Follow = cut.Discovery.UTC(), cut.Repair.UTC(), cut.Follow.UTC()
	head := Checkpoint{Cutoffs: cut, Sequence: s.Sequence, State: evidence.HashBytes(tx.Bucket(metaBucket).Get(stateKey))}
	var err error
	if head.Tasks, err = evidence.HashValue(s.Tasks); err != nil {
		return Checkpoint{}, err
	}
	if head.Events, err = rowsDigest(tx.Bucket(journalBucket)); err != nil {
		return Checkpoint{}, err
	}
	head.Requests, err = rowsDigest(tx.Bucket(requestBucket))
	return head, err
}

// References into bbolt live only until the end of the caller's transaction.
func rowsDigest(b *bolt.Bucket) (string, error) {
	var rows [][2][]byte
	err := b.ForEach(func(k, v []byte) error {
		if v == nil {
			return errInconsistent
		}
		rows = append(rows, [2][]byte{k, v})
		return nil
	})
	if err != nil {
		return "", err
	}
	return evidence.HashValue(rows)
}
