package identity

import (
	"errors"
	"path/filepath"
	"slices"
	"time"
)

// A client can resume from a previously observed digest. No arbitrary
// receipt lookup is exposed: only publications reachable from the live
// directory in the same configuration can be returned.
var ErrSyncHistory = errors.New("sync_history_requires_full_reconciliation")

type ChangeRecord struct {
	ChangeDigest string      `json:"change_digest"`
	Publication  Publication `json:"publication"`
}

type ChangeWindow struct {
	ConfigDigest    string         `json:"config_digest"`
	After           string         `json:"after"`
	DirectoryDigest string         `json:"directory_digest"`
	Generation      uint64         `json:"generation"`
	ExpiresAt       time.Time      `json:"expires_at"`
	Expired         bool           `json:"expired"`
	Records         []ChangeRecord `json:"records"`
}

func DirectoryChanges(path string, scope Scope, after string) (ChangeWindow, error) {
	if !exactDigest(after) {
		return ChangeWindow{}, ErrSyncHistory
	}
	root, err := syncRoot(filepath.Dir(path))
	if err != nil {
		return ChangeWindow{}, ErrSyncScope
	}
	defer root.Close()
	name := filepath.Base(path)
	base, err := loadSyncBase(root, name, scope, time.Now())
	if err != nil {
		return ChangeWindow{}, err
	}
	db, err := openSyncStore(root, true)
	if err != nil {
		return ChangeWindow{}, err
	}
	if db != nil {
		defer db.Close()
	}
	if !base.current(root, name) {
		return ChangeWindow{}, ErrSyncBase
	}
	w := ChangeWindow{ConfigDigest: base.configID, After: after, DirectoryDigest: base.directoryID, Generation: base.directory.Generation,
		ExpiresAt: base.directory.ExpiresAt, Records: []ChangeRecord{}}
	cursor, version := base.directoryID, base.directory.Generation
	bytesLeft := maxSyncBytes
	for cursor != after {
		if version <= 1 || len(w.Records) >= 256 {
			return ChangeWindow{}, ErrSyncHistory
		}
		p, digest, err := readReceipt(db, base.configID, cursor, version)
		if err != nil {
			return ChangeWindow{}, err
		}
		if p == nil {
			return ChangeWindow{}, ErrSyncHistory
		}
		raw, _, err := p.encode()
		if err != nil || len(raw) > bytesLeft {
			return ChangeWindow{}, ErrSyncHistory
		}
		bytesLeft -= len(raw)
		w.Records = append(w.Records, ChangeRecord{ChangeDigest: digest, Publication: *p})
		cursor, version = p.BaseDigest, version-1
	}
	slices.Reverse(w.Records)
	w.Expired = !time.Now().Before(w.ExpiresAt)
	return w, nil
}
