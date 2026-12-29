package livefeed

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

var (
	meta         = []byte("catchclaw.livefeed/v1")
	receipts     = []byte("livefeed/receipts")
	batches      = []byte("livefeed/batches")
	runs         = []byte("livefeed/runs")
	events       = []byte("livefeed/events")
	history      = []byte("livefeed/producer-history")
	buckets      = [][]byte{meta, receipts, batches, runs, events, history}
	stateKey     = []byte("state")
	checksumKey  = []byte("checksum")
	errUnchanged = errors.New("no state change")
)

// Store linearizes publication, grant changes and capture on one local file.
// Request bodies are read without holding the store lock.
type Store struct {
	mu       sync.Mutex
	db       *bolt.DB
	reg      registration
	clock    func() time.Time
	last     time.Time
	instance string
}

type manifest struct {
	Binding    string               `json:"binding"`
	Instance   string               `json:"instance,omitempty"`
	Generation uint64               `json:"generation"`
	UpdatedAt  time.Time            `json:"updated_at"`
	Sources    map[string]*progress `json:"sources"`
}

type progress struct {
	GrantGeneration uint64    `json:"grant_generation"`
	GrantBinding    string    `json:"grant_binding"`
	NotBefore       time.Time `json:"not_before"`
	ExpiresAt       time.Time `json:"expires_at"`
	Revoked         bool      `json:"revoked"`
	Sequence        uint64    `json:"sequence"`
	LastReceipt     uint64    `json:"last_receipt"`
	ReceivedAt      time.Time `json:"received_at,omitzero"`
	GapThrough      uint64    `json:"gap_through,omitempty"`
}

func (p progress) active(at time.Time) bool {
	return !p.Revoked && !at.Before(p.NotBefore) && at.Before(p.ExpiresAt)
}

// A clock crossing also changes what a reader can see. Compute it without
// writing on read, then fold it into the next durable publication.
func (m *manifest) visible(at time.Time) uint64 {
	n := m.Generation
	for _, p := range m.Sources {
		if p.Revoked {
			continue
		}
		for _, edge := range []time.Time{p.NotBefore, p.ExpiresAt} {
			if edge.After(m.UpdatedAt) && !at.Before(edge) {
				n++
			}
		}
	}
	return n
}

func (m *manifest) advance(now time.Time) {
	m.Generation = m.visible(now) + 1
	m.UpdatedAt = now
}

func (m *manifest) save(tx *bolt.Tx) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	b := tx.Bucket(meta)
	if err := b.Put(stateKey, raw); err != nil {
		return err
	}
	if err := markCheckpointWrite(tx); err != nil {
		return err
	}
	if err := markAssetIndexWrite(tx); err != nil {
		return err
	}
	if err := markCorrelationWrite(tx); err != nil {
		return err
	}
	return b.Put(checksumKey, []byte(evidence.HashBytes(raw)))
}

func load(tx *bolt.Tx, r registration, now time.Time) (*manifest, error) {
	for _, key := range buckets {
		if tx.Bucket(key) == nil {
			return nil, errCorrupt
		}
	}
	b := tx.Bucket(meta)
	raw := b.Get(stateKey)
	var m manifest
	if len(raw) == 0 || len(raw) > 1<<20 || evidence.HashBytes(raw) != string(b.Get(checksumKey)) ||
		json.Unmarshal(raw, &m) != nil || m.UpdatedAt.IsZero() || m.Generation == 0 || m.Generation > ^uint64(0)-2*MaxSources-1 {
		return nil, errCorrupt
	}
	if m.Binding != r.binding || len(m.Sources) != len(r.producers) {
		return nil, errBinding
	}
	if m.Instance != "" && !evidence.IsHash(m.Instance) {
		return nil, errCorrupt
	}
	if now.Before(m.UpdatedAt) {
		return nil, errClock
	}
	for id := range r.producers {
		p := m.Sources[id]
		if p == nil || p.GrantGeneration == 0 || !evidence.IsHash(p.GrantBinding) ||
			p.NotBefore.IsZero() || !p.ExpiresAt.After(p.NotBefore) || p.ReceivedAt.After(m.UpdatedAt) ||
			(p.Sequence == 0) != p.ReceivedAt.IsZero() || (p.Sequence == 0) != (p.LastReceipt == 0) ||
			p.LastReceipt > m.Generation || p.Sequence > p.LastReceipt ||
			p.GapThrough != 0 && p.GapThrough <= p.Sequence {
			return nil, errCorrupt
		}
	}
	return &m, nil
}

// A running store retains its instance identity across reloads and every
// durable read and publication. A standalone store uses the original empty
// instance; the runtime's bound store must retain its exact original value.
func (s *Store) loadManifest(tx *bolt.Tx, r registration, now time.Time) (*manifest, error) {
	m, err := load(tx, r, now)
	if err != nil {
		return nil, err
	}
	if m.Instance != s.instance {
		return nil, errBinding
	}
	return m, nil
}

func Open(path string, cfg Config) (*Store, error) {
	return open(path, cfg, time.Now)
}

// OpenBound requires the registered service's persistent instance identity.
// An event file from a different control store cannot be silently adopted.
func OpenBound(path string, cfg Config, instance string) (*Store, error) {
	if !evidence.IsHash(instance) {
		return nil, errBinding
	}
	return openWithInstance(path, cfg, time.Now, instance)
}

func open(path string, cfg Config, clock func() time.Time) (*Store, error) {
	return openWithInstance(path, cfg, clock, "")
}

func openWithInstance(path string, cfg Config, clock func() time.Time, instance string) (*Store, error) {
	r, err := register(cfg)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	create := errors.Is(err, os.ErrNotExist)
	if path == "" || !create && (err != nil || !info.Mode().IsRegular() || info.Size() == 0) {
		return nil, errStorage
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, errStorage
	}
	s := &Store{db: db, clock: clock, instance: instance}
	if err := s.install(r, create); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	s.reg = registration{}
	if err != nil {
		return errStorage
	}
	return nil
}

// Call with mu held. Never backdate a receipt, including after a restart.
func (s *Store) now() (time.Time, error) {
	if s.db == nil {
		return time.Time{}, errStorage
	}
	now := s.clock().UTC()
	if now.IsZero() || now.Before(s.last) {
		return time.Time{}, errClock
	}
	s.last = now
	return now, nil
}

// Reload keeps source identities fixed. Any change to a grant requires an
// increasing generation, including revocation, renewal and key rotation.
func (s *Store) Reload(cfg Config) error {
	r, err := register(cfg)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.install(r, false)
}

func (s *Store) install(r registration, create bool) error {
	now, err := s.now()
	if err != nil {
		return err
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		var m *manifest
		if create {
			if k, _ := tx.Cursor().First(); k != nil {
				return errBinding
			}
			for _, key := range buckets {
				if _, err := tx.CreateBucket(key); err != nil {
					return err
				}
			}
			m = &manifest{Binding: r.binding, Instance: s.instance, Sources: make(map[string]*progress)}
		} else {
			existing, err := s.loadManifest(tx, r, now)
			if err != nil {
				return err
			}
			m = existing
		}
		changed := false
		// Account for the old grant windows before replacing any of them.
		next := m.visible(now) + 1
		// Keep a one-way reference to every issued digest, including retired
		// generations. The bearer and its configured digest are not stored.
		issued := tx.Bucket(history)
		for id, src := range r.producers {
			ref := []byte(evidence.HashBytes(src.token[:]))
			owner := issued.Get(ref)
			p := m.Sources[id]
			if create {
				p = &progress{}
				m.Sources[id] = p
			}
			if src.grant.Generation < p.GrantGeneration {
				return errStale
			}
			if src.grant.Generation == p.GrantGeneration {
				if src.binding != p.GrantBinding {
					return errChanged
				}
				if string(owner) != id {
					return errCorrupt
				}
				continue
			}
			if owner != nil && (string(owner) != id || !src.grant.Revoked) {
				return errReuse
			}
			if owner == nil {
				if err := issued.Put(ref, []byte(id)); err != nil {
					return err
				}
			}
			changed = true
			p.GrantGeneration, p.GrantBinding = src.grant.Generation, src.binding
			p.NotBefore, p.ExpiresAt, p.Revoked = src.grant.NotBefore, src.grant.ExpiresAt, src.grant.Revoked
		}
		if !changed {
			return errUnchanged
		}
		m.Generation, m.UpdatedAt = next, now
		return m.save(tx)
	})
	if err != nil && !errors.Is(err, errUnchanged) {
		return publicError(err)
	}
	s.reg = r
	return nil
}

func publicError(err error) error {
	if err == nil {
		return nil
	}
	if r, ok := err.(reason); ok {
		return r
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return errStorage
}

// Generation reads only registration and progress metadata, never batch bodies.
func (s *Store) Generation(ctx context.Context) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now, err := s.now()
	if err != nil {
		return 0, err
	}
	var n uint64
	err = s.db.View(func(tx *bolt.Tx) error {
		m, err := s.loadManifest(tx, s.reg, now)
		if err != nil {
			return err
		}
		n = m.visible(now)
		return nil
	})
	return n, publicError(err)
}
