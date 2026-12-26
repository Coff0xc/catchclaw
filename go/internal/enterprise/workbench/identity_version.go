package workbench

import (
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func validDirectoryVersion(v *identity.DirectoryVersion) bool {
	return v != nil && v.Generation > 0 && v.Generation <= 1<<53-1 && !v.AsOf.IsZero() &&
		v.AsOf.Location() == time.UTC && evidence.IsHash(v.Digest) && v.ValidBrokerLogouts()
}

// A conflict at the recorded generation survives restart. Only a strictly
// newer, complete version can replace it. A workspace cannot establish
// freshness outside its own history (e.g. when restoring an old backup).
func acceptsDirectory(previous, current *identity.DirectoryVersion) bool {
	if previous == nil || current == nil {
		return previous == current
	}
	if !validDirectoryVersion(previous) || !validDirectoryVersion(current) || current.Conflict ||
		current.AsOf.Before(previous.AsOf) || !current.PreservesBrokerLogouts(*previous) {
		return false
	}
	return current.Generation > previous.Generation || !previous.Conflict && *current == *previous
}

// pinIdentity runs outside the business write transaction and never calls
// the provider. Even a denied read can be the first observation of a
// revocation. Compare again inside the writer to avoid reverting a concurrent
// change. The case journal and business sequence remain untouched.
func (s *session) pinIdentity() bool {
	if s.access.directory == nil || s.db == nil {
		return true
	}
	var changed bool
	visit := func(tx *bolt.Tx) error {
		bucket := tx.Bucket(metadata)
		var h workspaceHeader
		if bucket == nil || !recoveryRecord(bucket.Get([]byte("format")), &h) || !h.validSchema() || h.Directory == nil ||
			h.Realm != s.access.directory.Realm() || h.Scope != s.access.scope {
			return errInvalidState
		}
		v := s.access.directory.Version()
		if *h.Directory == v {
			return nil
		}
		// Also persist a newly observed conflict, including one following
		// several uncommitted directory refreshes.
		candidate := v
		candidate.Conflict = false
		if !acceptsDirectory(h.Directory, &candidate) {
			return errInvalidState
		}
		if !tx.Writable() {
			changed = true
			return nil
		}
		h.Directory = &v
		return putHeader(tx, h)
	}
	if err := s.db.View(visit); err != nil {
		return false
	}
	return !changed || s.db.Update(visit) == nil
}
