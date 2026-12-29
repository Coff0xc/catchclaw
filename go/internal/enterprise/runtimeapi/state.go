package runtimeapi

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

var (
	controlBucket      = []byte("runtime-control/v1")
	controlKey         = []byte("config")
	instanceKey        = []byte("instance")
	auditBucket        = []byte("runtime-review-receipts")
	bindingBucket      = []byte("runtime-request-bindings")
	errRequestConflict = errors.New("runtime request identity conflicts")
)

const (
	maxControlBytes = 4 << 20
	maxAuditRead    = 100
	maxAuditScan    = 2000
)

// The control store is separate from the evidence receiver. Config updates
// require both stores to accept the candidate before a request may proceed.
type controlStore struct {
	db       *bolt.DB
	instance string
}

func openControl(directory string) (*controlStore, error) {
	path := filepath.Join(directory, "runtime-control.db")
	if err := regularIfPresent(path); err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	var instance string
	err = db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(controlBucket) != nil {
			if tx.Bucket(auditBucket) == nil || tx.Bucket(bindingBucket) == nil {
				return errors.New("runtime control store is incomplete")
			}
			instance = string(tx.Bucket(controlBucket).Get(instanceKey))
			if !evidence.IsHash(instance) {
				return errors.New("runtime instance identity is missing")
			}
			_, err := loadControl(tx)
			if err != nil {
				return err
			}
			return initializeAdmissions(tx)
		}
		// Do not initialize a different application's state file.
		if key, _ := tx.Cursor().First(); key != nil {
			return errors.New("not a runtime control store")
		}
		for _, key := range [][]byte{controlBucket, auditBucket, bindingBucket} {
			if _, err := tx.CreateBucket(key); err != nil {
				return err
			}
		}
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			return err
		}
		instance = evidence.HashBytes(random[:])
		if err := tx.Bucket(controlBucket).Put(instanceKey, []byte(instance)); err != nil {
			return err
		}
		return initializeAdmissions(tx)
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &controlStore{db: db, instance: instance}, nil
}

func loadControl(tx *bolt.Tx) (controlRecord, error) {
	var record controlRecord
	bucket := tx.Bucket(controlBucket)
	if bucket == nil {
		return record, errors.New("runtime control store is missing")
	}
	raw := bucket.Get(controlKey)
	if raw == nil {
		return record, nil
	}
	if len(raw) > maxControlBytes || decodeStrict(raw, &record) != nil ||
		record.Revision == 0 || !evidence.IsHash(record.Digest) {
		return controlRecord{}, errors.New("runtime control state is malformed")
	}
	return record, nil
}

// Keep the opened control instance bound to its durable identity. The
// receiver independently checks the same binding on its own transactions.
func (s *controlStore) verifyInstance(tx *bolt.Tx) error {
	bucket := tx.Bucket(controlBucket)
	if bucket == nil || !evidence.IsHash(s.instance) || string(bucket.Get(instanceKey)) != s.instance {
		return errors.New("runtime control instance mismatch")
	}
	return nil
}

// Check the accepted control revision, required metadata and audit write
// capacity without exposing receipt counts or scanning historical entries.
// Exhausted capacity leaves the durable store readable. Missing or
// inconsistent control metadata returns an error.
func (s *controlStore) reviewWritesReady(revision uint64, digest string, limit uint64) (bool, error) {
	var available bool
	err := s.db.View(func(tx *bolt.Tx) error {
		if err := s.verifyInstance(tx); err != nil {
			return err
		}
		record, err := loadControl(tx)
		if err != nil {
			return err
		}
		if record.Revision != revision || record.Digest != digest {
			return errors.New("runtime control config mismatch")
		}
		audit := tx.Bucket(auditBucket)
		if audit == nil || tx.Bucket(bindingBucket) == nil || !admissionMetadataReady(tx) {
			return errors.New("runtime control store is incomplete")
		}
		available = auditCapacityAvailable(audit, limit)
		return nil
	})
	return available, err
}

func auditCapacityAvailable(bucket *bolt.Bucket, limit uint64) bool {
	return bucket.Sequence() < limit
}

type pendingConfig struct {
	previous controlRecord
	next     controlRecord
}

func (s *controlStore) prepare(config Config) (pendingConfig, error) {
	var result pendingConfig
	err := s.db.View(func(tx *bolt.Tx) error {
		if err := s.verifyInstance(tx); err != nil {
			return err
		}
		previous, err := loadControl(tx)
		if err != nil {
			return err
		}
		next, err := nextControl(previous, config)
		if err != nil {
			return err
		}
		result = pendingConfig{previous, next}
		return nil
	})
	return result, err
}

func (s *controlStore) commit(pending pendingConfig) error {
	if pending.previous.Revision == pending.next.Revision {
		return nil
	}
	raw, err := json.Marshal(pending.next)
	if err != nil || len(raw) > maxControlBytes {
		return errors.New("runtime control history exceeds its limit")
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := s.verifyInstance(tx); err != nil {
			return err
		}
		previous, err := loadControl(tx)
		if err != nil {
			return err
		}
		if previous.Revision != pending.previous.Revision || previous.Digest != pending.previous.Digest {
			return errors.New("runtime control state changed")
		}
		return tx.Bucket(controlBucket).Put(controlKey, raw)
	})
}

// AuditEntry holds bounded metadata about a decision or correlation read.
// It has no bearer tokens, native business records, or proposed action bodies.
type AuditEntry struct {
	ReceiptID          string         `json:"receipt_id"`
	Kind               string         `json:"kind"`
	ConsumerID         string         `json:"consumer_id"`
	Scopes             []ingest.Scope `json:"scopes"`
	At                 time.Time      `json:"at"`
	ConfigRevision     uint64         `json:"config_revision"`
	SnapshotGeneration uint64         `json:"snapshot_generation"`
	SubjectRef         string         `json:"subject_ref"`
	Decision           string         `json:"decision"`
	ResultRef          string         `json:"result_ref"`
}

func (s *controlStore) appendAudit(entry AuditEntry, bindingDigest string, limit uint64) (AuditEntry, error) {
	err := s.db.Update(func(tx *bolt.Tx) error {
		if err := s.verifyInstance(tx); err != nil {
			return err
		}
		return appendAuditTx(tx, &entry, bindingDigest, limit)
	})
	if err != nil {
		return AuditEntry{}, err
	}
	return entry, nil
}

func appendAuditTx(tx *bolt.Tx, entry *AuditEntry, bindingDigest string, limit uint64) error {
	if entry.At.IsZero() || !ingest.EvidenceReference(entry.ConsumerID) || !ingest.EvidenceReference(entry.SubjectRef) ||
		!evidence.IsHash(entry.ResultRef) || len(entry.Scopes) == 0 {
		return errors.New("invalid review receipt")
	}
	bucket := tx.Bucket(auditBucket)
	bindings := tx.Bucket(bindingBucket)
	if bucket == nil || bindings == nil {
		return errors.New("runtime audit store is missing")
	}
	if !auditCapacityAvailable(bucket, limit) {
		return errors.New("runtime audit capacity reached")
	}
	if bindingDigest != "" {
		raw, err := json.Marshal(struct {
			Consumer string
			Scopes   []ingest.Scope
			Request  string
		}{entry.ConsumerID, entry.Scopes, entry.SubjectRef})
		if err != nil {
			return err
		}
		key := []byte(evidence.HashBytes(raw))
		if prior := bindings.Get(key); prior != nil && !bytes.Equal(prior, []byte(bindingDigest)) {
			return errRequestConflict
		}
		if err := bindings.Put(key, []byte(bindingDigest)); err != nil {
			return err
		}
	}
	seq, err := bucket.NextSequence()
	if err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		Sequence uint64
		Entry    AuditEntry
	}{seq, *entry})
	if err != nil {
		return err
	}
	entry.ReceiptID = evidence.HashBytes(body)
	body, err = json.Marshal(entry)
	if err != nil {
		return err
	}
	return bucket.Put(auditKey(entry.ConsumerID, seq), body)
}

func auditKey(id string, seq uint64) []byte {
	result := make([]byte, len(id)+1+8)
	copy(result, id)
	binary.BigEndian.PutUint64(result[len(id)+1:], seq)
	return result
}

type AuditPage struct {
	Schema    string       `json:"schema"`
	Entries   []AuditEntry `json:"entries"`
	Truncated bool         `json:"truncated"`
}

func (s *controlStore) auditPage(grant ConsumerGrant) (AuditPage, error) {
	out := AuditPage{Schema: "catchclaw.runtime-review-receipts/v1", Entries: []AuditEntry{}}
	err := s.db.View(func(tx *bolt.Tx) error {
		if err := s.verifyInstance(tx); err != nil {
			return err
		}
		bucket := tx.Bucket(auditBucket)
		if bucket == nil {
			return errors.New("runtime audit store is missing")
		}
		prefix := append([]byte(grant.ID), 0)
		c := bucket.Cursor()
		// Each consumer sees only their own receipt sequence and current scopes.
		// Global sequence distances are not part of the public page.
		key, value := c.Seek(auditKey(grant.ID, ^uint64(0)))
		if key == nil {
			key, value = c.Last()
		} else if !bytes.HasPrefix(key, prefix) {
			key, value = c.Prev()
		}
		for scanned := 0; key != nil && bytes.HasPrefix(key, prefix); key, value = c.Prev() {
			if scanned == maxAuditScan {
				out.Truncated = true
				break
			}
			scanned++
			var entry AuditEntry
			if decodeStrict(value, &entry) != nil || entry.ConsumerID != grant.ID ||
				len(entry.Scopes) == 0 || !evidence.IsHash(entry.ReceiptID) {
				return errors.New("runtime review receipt is malformed")
			}
			if slices.ContainsFunc(entry.Scopes, func(scope ingest.Scope) bool {
				return !slices.Contains(grant.Scopes, scope)
			}) {
				continue
			}
			if len(out.Entries) == maxAuditRead {
				out.Truncated = true
				break
			}
			out.Entries = append(out.Entries, entry)
		}
		return nil
	})
	if err != nil {
		return AuditPage{}, fmt.Errorf("runtime review audit unavailable: %w", err)
	}
	return out, nil
}
