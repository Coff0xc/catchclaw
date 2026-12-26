package dispatch

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inspection"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

const recentEvents = 128

var (
	metaBucket    = []byte("dispatch/v1")
	requestBucket = []byte("dispatch/requests/v1")
	journalBucket = []byte("dispatch/events/v1")
	stateKey      = []byte("state")
	identityKey   = []byte("identity")
	checksumKey   = []byte("digest")
)

type state struct {
	Snapshot
	owner     *OwnerTimer        // per-call host evidence, never persisted
	Sequence  uint64             `json:"sequence"`
	Window    string             `json:"window"`
	ChangeKey string             `json:"change_key"`
	Submitted map[string]Receipt `json:"submitted"`
	RunHashes map[string]string  `json:"run_hashes"`
}

// Engine has one writer. Mutations start with an isolated copy of the most
// recent committed state. Returned snapshots never alias that copy.
type Engine struct {
	mu        sync.Mutex
	db        *bolt.DB
	closed    bool
	shared    bool
	raw       []byte
	memoryIDs map[string]string
	driver    *ingressSource
	plan      *inspection.Plan
}

// Open uses a separate dispatch database, or a process-local session if path
// is empty. The same file cannot be silently reused with different material.
func Open(path string, material []byte) (*Engine, error) {
	driver, err := newIngressSource(material)
	if err != nil {
		return nil, err
	}
	e := &Engine{driver: driver, memoryIDs: map[string]string{}}
	initial := state{Snapshot: Snapshot{
		Schema: Schema, Mode: "synthetic", Authorized: true, Grant: 1, Scope: driver.scope,
		IntervalSeconds: defaultInterval, Phase: phaseReady, Preview: driver.preview,
		Tasks: []Task{}, Leads: []Lead{}, Events: []Event{},
	}, Submitted: map[string]Receipt{}, RunHashes: map[string]string{}}
	e.raw, err = json.Marshal(initial)
	if err != nil {
		return nil, err
	}
	if path == "" {
		return e, nil
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	e.db = db
	if err = db.Update(e.initialize); err != nil {
		_ = db.Close()
		return nil, err
	}
	return e, nil
}

// Attach joins a host-owned database. The caller must close the engine
// before closing the host DB. The three dispatch buckets are namespaced.
func Attach(db *bolt.DB, material []byte, expected string) (*Engine, error) {
	return AttachWithPlan(db, material, expected, nil)
}

// AttachWithPlan registers an optional plan for a host workspace. Merely
// registering a plan cannot start it or change the persisted queue.
func AttachWithPlan(db *bolt.DB, material []byte, expected string, plan *inspection.Plan) (*Engine, error) {
	e, err := Open("", material)
	if err != nil {
		return nil, err
	}
	if plan != nil {
		scope := e.driver.scope
		if scope.TenantID != inspection.Tenant || scope.Region != inspection.Region || scope.Environment != inspection.Environment ||
			scope.Connector != "public-ingress" || !evidence.IsHash(plan.Preview().Revision) {
			return nil, errInspection
		}
		e.plan = plan
	}
	if db == nil {
		return e, nil
	}
	e.db, e.shared = db, true
	if err := db.Update(func(tx *bolt.Tx) error {
		if err := e.initialize(tx); err != nil {
			return err
		}
		st, err := e.decode()
		if err != nil {
			return err
		}
		if (expected == "" && st.Sequence != 0) || (expected != "" && expected != evidence.HashBytes(e.raw)) {
			return errors.New("dispatch state and workspace journal differ")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return e, nil
}

// A Join runs inside the same transaction as the queue. In memory the
// transaction argument is nil. Do not publish a new host view until ApplyTo
// or TickTo succeeds. A rollback also rolls back the request ID.
type Join func(*bolt.Tx, []json.RawMessage, string) error

func (e *Engine) initialize(tx *bolt.Tx) error {
	meta := tx.Bucket(metaBucket)
	if tx.Bucket(failoverBucket) != nil || (meta != nil && meta.Get(failoverBucket) != nil) {
		return errors.New("dispatch requires supervised access")
	}
	if meta == nil {
		// An existing unrelated database is never a valid scratch space.
		if key, _ := tx.Cursor().First(); key != nil && !e.shared {
			return errors.New("dispatch requires its own database")
		}
		for _, name := range [][]byte{metaBucket, requestBucket, journalBucket} {
			if _, err := tx.CreateBucket(name); err != nil {
				return err
			}
		}
		if err := tx.Bucket(metaBucket).Put(identityKey, []byte(e.driver.identity)); err != nil {
			return err
		}
		return writeState(tx, e.raw)
	}
	if !bytes.Equal(meta.Get(identityKey), []byte(e.driver.identity)) || tx.Bucket(requestBucket) == nil || tx.Bucket(journalBucket) == nil {
		return errors.New("dispatch material, scope or journal changed")
	}
	e.raw = bytes.Clone(meta.Get(stateKey))
	if !bytes.Equal(meta.Get(checksumKey), []byte(evidence.HashBytes(e.raw))) {
		return errors.New("dispatch snapshot checksum mismatch")
	}
	s, err := e.decode()
	if err != nil {
		return err
	}
	if uint64(len(s.Events)) > s.Sequence || len(s.Events) > recentEvents || (s.Inspection != nil && len(s.Events) == 0) {
		return errors.New("invalid dispatch journal tail")
	}
	// Compare only the retained suffix. Earlier ingress-only installations
	// need neither a new anchor nor a rewrite before their first opt-in.
	tail := s.Sequence - uint64(len(s.Events))
	var history inspectionHistory
	var seen uint64
	err = tx.Bucket(journalBucket).ForEach(func(key, value []byte) error {
		seen++
		var event Event
		if !bytes.Equal(key, sequenceKey(seen)) || json.Unmarshal(value, &event) != nil || event.Sequence != seen {
			return errors.New("dispatch journal is incomplete")
		}
		if seen > s.Sequence || (seen > tail && event != s.Events[seen-tail-1]) {
			return errors.New("dispatch journal and retained events differ")
		}
		if !history.observe(event) {
			return errInspection
		}
		return nil
	})
	if err != nil {
		return err
	}
	if seen != s.Sequence {
		return errors.New("dispatch journal and state differ")
	}
	if !history.matches(s.Inspection) {
		return errInspection
	}
	return e.verifyInspection(&s)
}

func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if e.db != nil && !e.shared {
		return e.db.Close()
	}
	return nil
}

func (e *Engine) decode() (state, error) {
	var s state
	if e.closed {
		return s, errors.New("dispatch engine closed")
	}
	if err := json.Unmarshal(e.raw, &s); err != nil {
		return s, err
	}
	if !s.ValidEnvelope() || s.Mode != "synthetic" || s.Scope != e.driver.scope || s.Grant == 0 ||
		s.IntervalSeconds < 1 || s.IntervalSeconds > 86400 || (s.Enabled && (s.NextAt.IsZero() || !s.Authorized)) ||
		s.Submitted == nil || s.RunHashes == nil || len(s.PastChecks) > MaxPastChecks {
		return s, errors.New("invalid dispatch state")
	}
	if s.Inspection != nil && (e.plan == nil || s.Inspection.Report.Revision != e.plan.Preview().Revision) {
		return s, errInspection
	}
	return s, nil
}

func (e *Engine) View() (Snapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s, err := e.decode()
	if err != nil {
		return Snapshot{}, err
	}
	return s.public(), nil
}

func (s state) public() Snapshot {
	if !s.Authorized {
		return Snapshot{Schema: Schema, Mode: "synthetic", Phase: s.Phase, Round: s.Round, Grant: s.Grant,
			IntervalSeconds: s.IntervalSeconds, Tasks: []Task{}, Leads: []Lead{}, Events: []Event{}}
	}
	return s.Snapshot
}

func sequenceKey(i uint64) []byte { return binary.BigEndian.AppendUint64(nil, i) }

func writeState(tx *bolt.Tx, raw []byte) error {
	meta := tx.Bucket(metaBucket)
	if err := meta.Put(stateKey, raw); err != nil {
		return err
	}
	return meta.Put(checksumKey, []byte(evidence.HashBytes(raw)))
}

func (e *Engine) replayed(id, hash string) (bool, error) {
	if id == "" {
		return false, nil
	}
	prior := e.memoryIDs[id]
	if e.db != nil {
		err := e.db.View(func(tx *bolt.Tx) error {
			prior = string(tx.Bucket(requestBucket).Get([]byte(id)))
			return nil
		})
		if err != nil {
			return false, err
		}
	}
	if prior != "" && prior != hash {
		return false, errors.New("request ID already refers to a different command")
	}
	return prior != "", nil
}

// persist commits the idempotency key, all new audit records and the next
// timer/queue state together. On failure the previous view stays usable.
func (e *Engine) persist(s *state, previous uint64, id, hash string, join func(*bolt.Tx, string) error) error {
	raw, fresh, err := s.candidate(previous)
	if err != nil {
		return err
	}
	if len(fresh) == 0 && id == "" {
		return nil
	}
	if e.db != nil {
		err = e.db.Update(func(tx *bolt.Tx) error {
			return writeDispatch(tx, id, hash, raw, fresh, join)
		})
		if err != nil {
			return err
		}
	} else {
		if len(fresh) != 0 && join != nil {
			if err := join(nil, evidence.HashBytes(raw)); err != nil {
				return err
			}
		}
		if id != "" {
			e.memoryIDs[id] = hash
		}
	}
	if len(fresh) != 0 {
		e.raw = raw
	}
	return nil
}

// candidate serializes the queue and retains every newly emitted event,
// including a batch larger than the public tail.
func (s *state) candidate(previous uint64) ([]byte, []Event, error) {
	n := int(s.Sequence - previous)
	if n == 0 {
		return nil, nil, nil
	}
	fresh := s.Events[len(s.Events)-n:]
	if len(s.Events) > recentEvents {
		s.Events = s.Events[len(s.Events)-recentEvents:]
	}
	raw, err := json.Marshal(s)
	return raw, fresh, err
}

func writeDispatch(tx *bolt.Tx, id, hash string, raw []byte, fresh []Event, join func(*bolt.Tx, string) error) error {
	if id != "" {
		if err := tx.Bucket(requestBucket).Put([]byte(id), []byte(hash)); err != nil {
			return err
		}
	}
	// A validated duplicate may touch temporary receipt bookkeeping.
	// Reserve its ID without replacing a snapshot or invoking a host join.
	if len(fresh) == 0 {
		return nil
	}
	j := tx.Bucket(journalBucket)
	for _, event := range fresh {
		data, err := json.Marshal(event)
		if err != nil {
			return err
		}
		key := sequenceKey(event.Sequence)
		if j.Get(key) != nil {
			return errors.New("duplicate dispatch sequence")
		}
		if err := j.Put(key, data); err != nil {
			return err
		}
	}
	if join != nil {
		if err := join(tx, evidence.HashBytes(raw)); err != nil {
			return err
		}
	}
	return writeState(tx, raw)
}

// History reads ordered records after a sequence number. A process-only
// session exposes its retained tail and never pretends it has older records.
func (e *Engine) History(after uint64, limit int) ([]Event, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s, err := e.decode()
	if err != nil {
		return nil, err
	}
	if !s.Authorized || limit < 1 || limit > 500 {
		return nil, errors.New("history requires authorization and a limit of 1 to 500")
	}
	out := []Event{}
	if after >= s.Sequence {
		return out, nil
	}
	if e.db == nil {
		if s.Events[0].Sequence > after+1 {
			return nil, fmt.Errorf("earliest retained event is %d", s.Events[0].Sequence)
		}
		for _, v := range s.Events {
			if v.Sequence > after && len(out) < limit {
				out = append(out, v)
			}
		}
		return out, nil
	}
	err = e.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(journalBucket)
		for n := after + 1; n <= s.Sequence && len(out) < limit; n++ {
			var event Event
			if err := json.Unmarshal(b.Get(sequenceKey(n)), &event); err != nil || event.Sequence != n {
				return errors.New("missing or invalid dispatch event")
			}
			out = append(out, event)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
