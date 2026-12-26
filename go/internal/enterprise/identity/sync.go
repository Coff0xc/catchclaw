package identity

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// SyncRequest takes the trust inputs separately from the untrusted page
// inbox. A dry run neither locks the workbench nor creates publication state.
type SyncRequest struct {
	Scope           Scope
	ConfigPath      string
	ManifestPath    string
	ManifestDigest  string
	PagesPath       string
	Publish         bool
	ExpectedChanges string
}

type SyncResult struct {
	State           string       `json:"state"`
	ConfigDigest    string       `json:"config_digest"`
	DirectoryDigest string       `json:"directory_digest"`
	Generation      uint64       `json:"generation"`
	ExpiresAt       time.Time    `json:"expires_at"`
	ChangeDigest    string       `json:"change_digest,omitempty"`
	Publication     *Publication `json:"publication,omitempty"`
}

type syncBase struct {
	cfg                   Config
	directory             Directory
	configID, directoryID string
	logouts               map[string]int64
}

func validSyncWindow(generation uint64, asOf, expires, now time.Time) bool {
	return generation > 0 && generation <= 1<<53-1 && !asOf.IsZero() && asOf.Location() == time.UTC && expires.Location() == time.UTC &&
		!asOf.After(now) && expires.After(asOf) && expires.Sub(asOf) <= 24*time.Hour
}

func loadSyncBase(root *os.Root, name string, scope Scope, now time.Time) (syncBase, error) {
	var b syncBase
	raw, err := syncRead(root, name, maxConfigBytes)
	if err != nil {
		return b, ErrSyncScope
	}
	b.configID, err = decodeDocument(raw, &b.cfg)
	if err != nil || !b.cfg.valid(scope) || strings.EqualFold(name, b.cfg.Directory) ||
		strings.EqualFold(b.cfg.Directory, syncStoreName) || strings.EqualFold(name, syncStoreName) {
		return b, ErrSyncScope
	}
	raw, err = syncRead(root, b.cfg.Directory, maxDirectoryBytes)
	if err != nil {
		return b, ErrSyncBase
	}
	b.directoryID, err = decodeDocument(raw, &b.directory)
	d := b.directory
	// An expired, well-formed baseline is useful for repair comparisons
	// only. It confers no permission and cannot be replayed as a fresh batch.
	if err != nil || d.Scope != scope || d.Issuer != b.cfg.Issuer || d.TenantValue != b.cfg.TenantValue ||
		!validSyncWindow(d.Generation, d.AsOf, d.ExpiresAt, now) {
		return b, ErrSyncBase
	}
	b.logouts, err = d.brokerLogouts(b.cfg, nil)
	if err != nil {
		return b, ErrSyncBase
	}
	if _, err = d.members(b.cfg); err != nil {
		return b, ErrSyncBase
	}
	return b, nil
}

func (b syncBase) result(state string) SyncResult {
	return SyncResult{State: state, ConfigDigest: b.configID, DirectoryDigest: b.directoryID,
		Generation: b.directory.Generation, ExpiresAt: b.directory.ExpiresAt}
}

// DirectoryStatus exposes the local cursor and its committed change list.
// A manually supplied full snapshot need not have a synchronization receipt.
func DirectoryStatus(path string, scope Scope) (SyncResult, error) {
	root, err := syncRoot(filepath.Dir(path))
	if err != nil {
		return SyncResult{}, ErrSyncScope
	}
	defer root.Close()
	b, err := loadSyncBase(root, filepath.Base(path), scope, time.Now())
	if err != nil {
		return SyncResult{}, err
	}
	return b.status(root, filepath.Base(path))
}

// The first read checks scope before touching the private store. Check again
// under its shared lock in case a concurrent publish changed the cursor.
func (b syncBase) current(root *os.Root, name string) bool {
	now, err := loadSyncBase(root, name, b.cfg.Scope, time.Now())
	return err == nil && now.configID == b.configID && now.directoryID == b.directoryID
}

func (b syncBase) status(root *os.Root, name string) (SyncResult, error) {
	db, err := openSyncStore(root, true)
	if err != nil {
		return SyncResult{}, err
	}
	if db != nil {
		defer db.Close()
	}
	if !b.current(root, name) {
		return SyncResult{}, ErrSyncBase
	}
	r := b.result("full_snapshot")
	r.Publication, r.ChangeDigest, err = readReceipt(db, b.configID, b.directoryID, b.directory.Generation)
	if err != nil {
		return SyncResult{}, err
	}
	if r.Publication != nil {
		r.State = "published"
	}
	if !time.Now().Before(r.ExpiresAt) {
		r.State = "expired"
	}
	return r, nil
}

func (req SyncRequest) manifest(b syncBase, now time.Time) (DirectoryManifest, error) {
	var m DirectoryManifest
	if !exactDigest(req.ManifestDigest) {
		return m, ErrSyncManifest
	}
	dir, err := syncRoot(filepath.Dir(req.ManifestPath))
	if err != nil {
		return m, ErrSyncManifest
	}
	defer dir.Close()
	raw, err := syncRead(dir, filepath.Base(req.ManifestPath), maxDirectoryBytes)
	if err != nil || evidence.HashBytes(raw) != req.ManifestDigest {
		return m, ErrSyncManifest
	}
	if _, err := decodeDocument(raw, &m); err != nil || !m.valid(b.cfg, b.configID) {
		return m, ErrSyncManifest
	}
	if !validSyncWindow(m.Generation, m.AsOf, m.ExpiresAt, now) || !now.Before(m.ExpiresAt) ||
		m.Generation < b.directory.Generation || m.Generation > b.directory.Generation+1 || m.AsOf.Before(b.directory.AsOf) {
		return m, ErrSyncTime
	}
	return m, nil
}

// SyncDirectory reconciles a complete version locally. The only cursor is
// the existing full directory. Staged receipts cannot authorize a login.
func SyncDirectory(req SyncRequest) (SyncResult, error) {
	return syncDirectory(req, time.Now)
}

func syncDirectory(req SyncRequest, clock func() time.Time) (SyncResult, error) {
	if req.Publish && !exactDigest(req.ExpectedChanges) || !req.Publish && req.ExpectedChanges != "" {
		return SyncResult{}, ErrSyncApproval
	}
	started := clock()
	root, err := syncRoot(filepath.Dir(req.ConfigPath))
	if err != nil {
		return SyncResult{}, ErrSyncScope
	}
	defer root.Close()
	name := filepath.Base(req.ConfigPath)
	base, err := loadSyncBase(root, name, req.Scope, started)
	if err != nil {
		return SyncResult{}, err
	}
	m, err := req.manifest(base, started)
	if err != nil {
		return SyncResult{}, err
	}
	pages, err := syncRoot(req.PagesPath)
	if err != nil {
		return SyncResult{}, ErrSyncPage
	}
	defer pages.Close()
	next, err := m.assemble(base.cfg, pages)
	if err != nil {
		return SyncResult{}, err
	}
	if _, err = next.brokerLogouts(base.cfg, base.logouts); err != nil {
		return SyncResult{}, ErrSyncCoverage
	}
	raw, nextID, err := syncDocument(next)
	if err != nil {
		return SyncResult{}, err
	}
	if m.Generation == base.directory.Generation {
		if base.directoryID != nextID {
			return SyncResult{}, ErrSyncBase
		}
		r, err := base.status(root, name)
		if err != nil {
			return SyncResult{}, err
		}
		if r.State != "published" || r.Publication == nil || r.Publication.ManifestDigest != req.ManifestDigest ||
			r.Publication.BaseDigest != m.BaseDigest {
			return SyncResult{}, ErrSyncBase
		}
		if req.Publish && r.ChangeDigest != req.ExpectedChanges {
			return SyncResult{}, ErrSyncApproval
		}
		r.State = "already_published"
		return r, nil
	}
	if m.BaseDigest != base.directoryID {
		return SyncResult{}, ErrSyncBase
	}
	if !m.withdrawals(base.cfg, base.directory, next) {
		return SyncResult{}, ErrSyncCoverage
	}
	p, err := buildPublication(base.cfg, base.directory, next, base.configID, base.directoryID, req.ManifestDigest, nextID)
	if err != nil {
		return SyncResult{}, err
	}
	_, approval, err := p.encode()
	if err != nil {
		return SyncResult{}, err
	}
	r := SyncResult{State: "preview", ConfigDigest: base.configID, DirectoryDigest: nextID, Generation: next.Generation,
		ExpiresAt: next.ExpiresAt, ChangeDigest: approval, Publication: &p}
	if !req.Publish {
		return r, nil
	}
	if req.ExpectedChanges != approval {
		return SyncResult{}, ErrSyncApproval
	}
	db, err := openSyncStore(root, false)
	if err != nil {
		return SyncResult{}, err
	}
	defer db.Close()
	check := func() error {
		now := clock()
		if now.UTC().Before(started.UTC()) || !now.Before(next.ExpiresAt) {
			return ErrSyncTime
		}
		active, e := loadSyncBase(root, name, req.Scope, now)
		if e != nil || active.configID != base.configID || active.directoryID != base.directoryID {
			return ErrSyncBase
		}
		pin, e := req.manifest(active, now)
		if e != nil || pin.ExportVersion != m.ExportVersion {
			return ErrSyncManifest
		}
		return nil
	}
	if err = check(); err != nil {
		return SyncResult{}, err
	}
	if err = reserveReceipt(db, p); err != nil {
		return SyncResult{}, err
	}
	if err = syncParent(root); err != nil {
		return SyncResult{}, err
	}
	if err = replaceDirectory(root, base.cfg.Directory, raw, check); err != nil {
		return SyncResult{}, err
	}
	r.State = "published"
	return r, nil
}
