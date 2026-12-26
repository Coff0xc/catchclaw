package identity

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

const (
	syncStoreName = ".catchclaw-directory-sync.db"
	syncBucket    = "directory-receipts-v1"
)

// Reject network shares, URLs, indirect directories and device files before
// opening inputs. File names from the manifest never reach the filesystem.
func syncRoot(path string) (*os.Root, error) {
	if path == "" || strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") || strings.Contains(path, "://") {
		return nil, ErrSyncScope
	}
	full, err := filepath.Abs(path)
	if err != nil || strings.HasPrefix(full, `\\`) || strings.Contains(strings.TrimPrefix(full, filepath.VolumeName(full)), ":") {
		return nil, ErrSyncScope
	}
	var first os.FileInfo
	for part := full; ; part = filepath.Dir(part) {
		info, e := os.Lstat(part)
		if e != nil || !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil, ErrSyncScope
		}
		if part == full {
			first = info
		}
		if part == filepath.Dir(part) {
			break
		}
	}
	root, err := os.OpenRoot(full)
	if err != nil {
		return nil, ErrSyncScope
	}
	if info, e := root.Stat("."); e != nil || !os.SameFile(info, first) {
		_ = root.Close()
		return nil, ErrSyncScope
	}
	return root, nil
}

func syncRead(r *os.Root, name string, max int64) ([]byte, error) {
	if !filepath.IsLocal(name) || name != filepath.Base(name) || strings.ContainsAny(name, `:\/`) {
		return nil, ErrSyncScope
	}
	before, err := r.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > max {
		return nil, ErrSyncScope
	}
	f, err := r.Open(name)
	if err != nil {
		return nil, ErrSyncScope
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(info, before) {
		return nil, ErrSyncScope
	}
	raw, err := io.ReadAll(io.LimitReader(f, before.Size()+1))
	after, e := r.Lstat(name)
	if err != nil || e != nil || int64(len(raw)) != before.Size() || !os.SameFile(before, after) || after.Size() != before.Size() ||
		!after.ModTime().Equal(before.ModTime()) {
		return nil, ErrSyncScope
	}
	return raw, nil
}

func openSyncStore(root *os.Root, readOnly bool) (*bolt.DB, error) {
	info, err := root.Lstat(syncStoreName)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, ErrSyncStore
		}
		if readOnly {
			return nil, nil
		}
	} else if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, ErrSyncStore
	}
	// Keep bbolt's ordinary process lock for the entire compare-and-publish
	// sequence. The database is trusted local state, never a supplied export.
	open := func(_ string, flags int, mode os.FileMode) (*os.File, error) {
		if info == nil {
			flags |= os.O_EXCL
		}
		f, e := root.OpenFile(syncStoreName, flags, mode)
		if e != nil {
			return nil, ErrSyncStore
		}
		held, e := f.Stat()
		actual, err := root.Lstat(syncStoreName)
		if e != nil || err != nil || !held.Mode().IsRegular() || !os.SameFile(actual, held) || info != nil && !os.SameFile(info, held) {
			_ = f.Close()
			return nil, ErrSyncStore
		}
		return f, nil
	}
	db, err := bolt.Open(syncStoreName, 0600, &bolt.Options{Timeout: time.Second, ReadOnly: readOnly, OpenFile: open})
	if err != nil {
		return nil, ErrSyncStore
	}
	return db, nil
}

func receiptKey(configID, directoryID string) []byte { return []byte(configID + "/" + directoryID) }

// No head pointer lives in the journal. The full directory is the only
// published cursor, even if a process stopped immediately after this write.
func reserveReceipt(db *bolt.DB, publication Publication) error {
	raw, digest, err := publication.encode()
	if err != nil {
		return err
	}
	value := append([]byte(digest+"\n"), raw...)
	key := receiptKey(publication.ConfigDigest, publication.DirectoryDigest)
	err = db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(syncBucket))
		if err != nil {
			return err
		}
		if old := b.Get(key); old != nil {
			if !bytes.Equal(old, value) {
				return ErrSyncStore
			}
			return nil
		}
		return b.Put(key, value)
	})
	if err != nil {
		return ErrSyncStore
	}
	return nil
}

func readReceipt(db *bolt.DB, configID, directoryID string, generation uint64) (*Publication, string, error) {
	if db == nil {
		return nil, "", nil
	}
	var found *Publication
	var digest string
	err := db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(syncBucket))
		if b == nil {
			return nil
		}
		entry := b.Get(receiptKey(configID, directoryID))
		if entry == nil {
			return nil
		}
		h, raw, ok := bytes.Cut(entry, []byte("\n"))
		if !ok || len(raw) > maxSyncBytes || string(h) != evidence.HashBytes(raw) {
			return ErrSyncStore
		}
		var p Publication
		if json.Unmarshal(raw, &p) != nil || !p.valid(configID, directoryID, generation) {
			return ErrSyncStore
		}
		check, _, err := p.encode()
		if err != nil || !bytes.Equal(check, raw) {
			return ErrSyncStore
		}
		found, digest = &p, string(h)
		return nil
	})
	if err != nil {
		return nil, "", ErrSyncStore
	}
	return found, digest, nil
}

func syncParent(root *os.Root) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := root.Open(".")
	if err != nil {
		return ErrSyncPublish
	}
	defer d.Close()
	if d.Sync() != nil {
		return ErrSyncPublish
	}
	return nil
}

// No truncation of the active file. Stage in its own directory, recheck
// authorization after the write and publish with a single local rename.
func replaceDirectory(root *os.Root, name string, raw []byte, check func() error) error {
	stage := ".directory-stage-" + rand.Text()
	f, err := root.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrSyncPublish
	}
	remove := true
	defer func() {
		if remove {
			_ = root.Remove(stage)
		}
	}()
	n, writeErr := f.Write(raw)
	syncErr := f.Sync()
	closeErr := f.Close()
	if n != len(raw) || writeErr != nil || syncErr != nil || closeErr != nil {
		return ErrSyncPublish
	}
	if err := check(); err != nil {
		return err
	}
	if root.Rename(stage, name) != nil {
		return ErrSyncPublish
	}
	remove = false
	if err := syncParent(root); err != nil {
		return err
	}
	checkRaw, err := syncRead(root, name, maxDirectoryBytes)
	if err != nil || !bytes.Equal(checkRaw, raw) {
		return ErrSyncPublish
	}
	return nil
}
