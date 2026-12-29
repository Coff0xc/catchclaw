package runtimeconnector

import (
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

const spoolDBName = "cursor.db"

var (
	cursorBucket = []byte("otlp-spool/v1")
	cursorKey    = []byte("cursor")
	cursorHash   = []byte("checksum")
)

type spoolCursor struct {
	Binding     string    `json:"binding"`
	Generation  uint64    `json:"generation"`
	Next        uint64    `json:"next_sequence"`
	Pending     string    `json:"pending_projection"`
	LastReceipt time.Time `json:"last_receipt,omitzero"`
}

func (c spoolCursor) valid() bool {
	return evidence.IsHash(c.Binding) && c.Generation != 0 && c.Next != 0 &&
		(c.Pending == "" || evidence.IsHash(c.Pending)) && (c.Next == 1) == c.LastReceipt.IsZero()
}

func openSpoolCursor(root *os.Root, config deliveryConfig) (*bolt.DB, spoolCursor, error) {
	var cursor spoolCursor
	info, err := root.Lstat(spoolDBName)
	create := errors.Is(err, os.ErrNotExist)
	if !create && (err != nil || !info.Mode().IsRegular() || info.Size() == 0) {
		return nil, cursor, errSpoolState
	}
	// Bolt supplies an exclusive process lock; the file itself is opened under
	// the retained root, and existing non-regular or replaced files are refused.
	db, err := bolt.Open(spoolDBName, 0o600, &bolt.Options{Timeout: time.Second,
		OpenFile: func(_ string, flags int, mode os.FileMode) (*os.File, error) {
			if create {
				flags |= os.O_CREATE | os.O_EXCL
			} else {
				flags &= ^os.O_CREATE
			}
			file, err := root.OpenFile(spoolDBName, flags, mode)
			if err != nil {
				return nil, errSpoolState
			}
			current, err := file.Stat()
			if err != nil || !current.Mode().IsRegular() || (!create && !os.SameFile(info, current)) {
				_ = file.Close()
				return nil, errSpoolState
			}
			return file, nil
		}})
	if err != nil {
		return nil, cursor, errSpoolState
	}
	if create {
		cursor = spoolCursor{Binding: config.binding, Generation: config.Generation, Next: 1}
		err = db.Update(func(tx *bolt.Tx) error {
			bucket, err := tx.CreateBucket(cursorBucket)
			if err != nil {
				return errSpoolState
			}
			return putCursor(bucket, cursor)
		})
	} else {
		err = db.View(func(tx *bolt.Tx) error {
			current, err := readCursor(tx)
			cursor = current
			return err
		})
	}
	if err == nil && (cursor.Binding != config.binding || config.Generation < cursor.Generation) {
		err = errSpoolBinding
	}
	if err != nil {
		_ = db.Close()
		return nil, spoolCursor{}, err
	}
	return db, cursor, nil
}

func readCursor(tx *bolt.Tx) (spoolCursor, error) {
	var c spoolCursor
	bucket := tx.Bucket(cursorBucket)
	if bucket == nil {
		return c, errSpoolState
	}
	data := bucket.Get(cursorKey)
	if len(data) == 0 || len(data) > 4096 || evidence.HashBytes(data) != string(bucket.Get(cursorHash)) {
		return spoolCursor{}, errSpoolState
	}
	// The checksum proves the exact stored bytes. Use the existing strict
	// local document contract as well, so a restored cursor from an unknown
	// writer cannot be silently interpreted and rewritten as v1 state.
	// Also retain the raw integer decoding rules of the original reader:
	// canonicalization must not round or coerce a fractional sequence.
	fields, ok := localDocument(data, &c)
	// Every v1 writer explicitly records a string even when nothing is
	// pending. Missing or null cannot attest that a lost seal was empty.
	_, pendingPresent := fields["pending_projection"].(string)
	if !ok || !pendingPresent || json.Unmarshal(data, &c) != nil || !c.valid() {
		return spoolCursor{}, errSpoolState
	}
	return c, nil
}

func putCursor(bucket *bolt.Bucket, c spoolCursor) error {
	if !c.valid() {
		return errSpoolState
	}
	data, err := json.Marshal(c)
	if err != nil || bucket.Put(cursorKey, data) != nil || bucket.Put(cursorHash, []byte(evidence.HashBytes(data))) != nil {
		return errSpoolState
	}
	return nil
}

func (s *Spool) save(c spoolCursor) error {
	if c == s.cursor {
		return nil
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		prior, err := readCursor(tx)
		if err != nil || prior != s.cursor {
			return errSpoolState
		}
		return putCursor(tx.Bucket(cursorBucket), c)
	})
	if err != nil {
		return errSpoolState
	}
	s.cursor = c
	return nil
}
