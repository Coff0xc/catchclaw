package identity

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestDirectorySyncInterruptedReceiptRestartAndFullRollback(t *testing.T) {
	s := setup(t)
	_, one := s.login(t, "stable-id-A")
	f := newSyncFixture(t, s, deactivateFirst)
	req, planned := f.approve(t)
	wrong := req
	wrong.ExpectedChanges = evidence.HashBytes(nil)
	if _, err := SyncDirectory(wrong); !errors.Is(err, ErrSyncApproval) {
		t.Fatal("incorrect approval")
	}
	wrong = req
	wrong.ManifestDigest = evidence.HashBytes(nil)
	if _, err := SyncDirectory(wrong); !errors.Is(err, ErrSyncManifest) {
		t.Fatal("untrusted manifest")
	}
	instant := time.Now().UTC()
	stage := 0
	_, err := syncDirectory(req, func() time.Time {
		stage++
		if stage == 3 {
			return planned.ExpiresAt
		}
		return instant
	})
	if !errors.Is(err, ErrSyncTime) || stage != 3 {
		t.Fatal("expiry at publication boundary", err)
	}
	current, err := DirectoryStatus(s.path, s.cfg.Scope)
	if err != nil || current.State != "full_snapshot" || current.Generation != 1 || current.Publication != nil {
		t.Fatal("reserved receipt moved the cursor")
	}
	if history, err := DirectoryChanges(s.path, s.cfg.Scope, current.DirectoryDigest); err != nil || len(history.Records) != 0 {
		t.Fatal("uncommitted receipt exposed")
	}
	if _, err := DirectoryChanges(s.path, s.cfg.Scope, planned.DirectoryDigest); !errors.Is(err, ErrSyncHistory) {
		t.Fatal("uncommitted receipt accepted as cursor")
	}
	entries, err := os.ReadDir(filepath.Dir(s.path))
	if err != nil || len(entries) != 3 {
		t.Fatal("expected config, active directory and private store")
	}
	for _, item := range entries {
		if strings.HasPrefix(item.Name(), ".directory-stage-") {
			t.Fatal("staging residue")
		}
	}
	if _, ok := s.c.Current(one, s.policy); !ok {
		t.Fatal("interrupted batch retired a grant")
	}

	// Restart against the same complete pages, including identical duplicates.
	retried, err := SyncDirectory(req)
	if err != nil || retried.State != "published" || retried.ChangeDigest != planned.ChangeDigest {
		t.Fatal("recovery", err)
	}
	if _, ok := s.c.Current(one, s.policy); ok {
		t.Fatal("deactivation missed")
	}
	changed, err := DirectoryStatus(s.path, s.cfg.Scope)
	if err != nil || changed.Generation != 2 || changed.ChangeDigest != planned.ChangeDigest {
		t.Fatal("cursor does not match receipt")
	}
	if len(changed.Publication.Changes) != 2 {
		t.Fatal("unexpected withdrawal count")
	}
	again, err := SyncDirectory(req)
	if err != nil || again.State != "already_published" || again.ChangeDigest != changed.ChangeDigest {
		t.Fatal("not idempotent")
	}
	open, err := Open(s.path, s.cfg.Scope)
	if err != nil || open.Version().Digest != retried.DirectoryDigest {
		t.Fatal("cannot read projection")
	}
	if grants, err := open.Eligible(s.policy); err != nil || len(grants) != 1 || grants[0].Name != "ben" {
		t.Fatal("restart changed permissions")
	}

	// Roll back the ingestion path with a newer, approved legacy snapshot.
	// Never lower a previously observed directory generation.
	d := clone(t, s.dir)
	d.Generation = 3
	d.AsOf = f.manifest.AsOf
	writeJSON(t, s.c.source, d)
	rolled, err := DirectoryStatus(s.path, s.cfg.Scope)
	if err != nil || rolled.State != "full_snapshot" || rolled.Publication != nil || rolled.Generation != 3 {
		t.Fatal("full snapshot fallback")
	}
	if history, err := DirectoryChanges(s.path, s.cfg.Scope, planned.DirectoryDigest); !errors.Is(err, ErrSyncHistory) || history.Records != nil {
		t.Fatal("invented a continuous history through a manual update")
	}
	if _, err := SyncDirectory(req); !errors.Is(err, ErrSyncTime) {
		t.Fatal("late older batch replaced fallback")
	}
	if _, ok := s.c.Current(one, s.policy); ok {
		t.Fatal("reactivation revived a retired session")
	}
	s.login(t, "stable-id-A")
}

func TestDirectorySyncResumeAfterTwoPublications(t *testing.T) {
	s := setup(t)
	start, err := DirectoryStatus(s.path, s.cfg.Scope)
	if err != nil {
		t.Fatal(err)
	}
	remove, _ := newSyncFixture(t, s, deactivateFirst).approve(t)
	first, err := SyncDirectory(remove)
	if err != nil {
		t.Fatal(err)
	}
	restore, _ := newSyncFixture(t, s, nil).approve(t)
	second, err := SyncDirectory(restore)
	if err != nil {
		t.Fatal(err)
	}
	all, err := DirectoryChanges(s.path, s.cfg.Scope, start.DirectoryDigest)
	if err != nil || all.DirectoryDigest != second.DirectoryDigest || all.Generation != 3 || all.Expired || len(all.Records) != 2 ||
		all.Records[0].ChangeDigest != first.ChangeDigest || all.Records[1].ChangeDigest != second.ChangeDigest {
		t.Fatal("missed withdrawal or reversed history", err)
	}
	next, err := DirectoryChanges(s.path, s.cfg.Scope, first.DirectoryDigest)
	if err != nil || len(next.Records) != 1 || next.Records[0].ChangeDigest != second.ChangeDigest {
		t.Fatal("duplicate replay from saved cursor")
	}
	for _, after := range []string{"invalid", evidence.HashBytes(nil)} {
		if r, err := DirectoryChanges(s.path, s.cfg.Scope, after); !errors.Is(err, ErrSyncHistory) || r.Records != nil {
			t.Fatal("unknown cursor disclosed partial history")
		}
	}
	other := s.cfg.Scope
	other.Region = "foreign"
	if _, err := DirectoryChanges(s.path, other, start.DirectoryDigest); !errors.Is(err, ErrSyncScope) {
		t.Fatal("other workspace")
	}
}

func TestDirectorySyncConflictGrantAndConcurrentPublish(t *testing.T) {
	s := setup(t)
	s.dir.Groups.Resources[1].Members = append(s.dir.Groups.Resources[1].Members, Member{Value: "u1", Type: "User"})
	s.dir.Generation++
	writeJSON(t, s.c.source, s.dir)
	if grants, err := s.c.Eligible(s.policy); err != nil || len(grants) != 1 {
		t.Fatal("conflict granted")
	}
	f := newSyncFixture(t, s, func(d *Directory) { d.Groups.Resources[1].Members = d.Groups.Resources[1].Members[:1] })
	req, preview := f.approve(t)
	found := false
	for _, change := range preview.Publication.Changes {
		if change.Kind == "membership" && change.Before == "conflict" && change.After == "mapped" {
			found = true
		}
	}
	if !found {
		t.Fatal("implicit new eligibility missing from preview")
	}
	removed := f.pages[3]
	data := rawPage(t, f, 3)
	if err := os.Remove(removed); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncDirectory(req); !errors.Is(err, ErrSyncPage) {
		t.Fatal("published incomplete membership")
	}
	if grants, err := s.c.Eligible(s.policy); err != nil || len(grants) != 1 {
		t.Fatal("partial batch silently authorized")
	}
	writeBytes(t, removed, data)
	var wg sync.WaitGroup
	var outputs [4]SyncResult
	var failures [4]error
	for i := range outputs {
		wg.Go(func() { outputs[i], failures[i] = SyncDirectory(req) })
	}
	wg.Wait()
	commits := 0
	for i, out := range outputs {
		if out.State == "published" {
			commits++
		}
		if failures[i] != nil && !errors.Is(failures[i], ErrSyncStore) && !errors.Is(failures[i], ErrSyncBase) {
			t.Fatal(failures[i])
		}
	}
	if commits != 1 {
		t.Fatalf("got %d publications", commits)
	}
	active, err := DirectoryStatus(s.path, s.cfg.Scope)
	if err != nil || active.ChangeDigest != preview.ChangeDigest {
		t.Fatal("unrecoverable publication")
	}
	if grants, err := s.c.Eligible(s.policy); err != nil || len(grants) != 2 {
		t.Fatal("approved complete change not visible")
	}

	root, err := syncRoot(filepath.Dir(s.path))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	db, err := openSyncStore(root, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(syncBucket))
		if b.Stats().KeyN != 1 {
			return ErrSyncStore
		}
		return b.Put(receiptKey(active.ConfigDigest, active.DirectoryDigest), []byte("damaged"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := DirectoryStatus(s.path, s.cfg.Scope); !errors.Is(err, ErrSyncStore) {
		t.Fatal("damaged receipt accepted")
	}
	if _, err := SyncDirectory(req); !errors.Is(err, ErrSyncStore) {
		t.Fatal("duplicate repaired damaged history silently")
	}
}

func TestDirectorySyncPinnedPathsAndFinalRecheck(t *testing.T) {
	s := setup(t)
	f := newSyncFixture(t, s, deactivateFirst)
	req, _ := f.approve(t)
	for _, path := range []string{"https://localhost.invalid/path", "//server.invalid/share", `\\server.invalid\share`} {
		bad := req
		bad.PagesPath = path
		if _, err := SyncDirectory(bad); !errors.Is(err, ErrSyncPage) {
			t.Fatal("accepted network location")
		}
	}
	original, err := os.ReadFile(s.c.source)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	calls := 0
	_, err = syncDirectory(req, func() time.Time {
		calls++
		if calls == 3 {
			writeBytes(t, f.request.ManifestPath, []byte("{}"))
		}
		return clock
	})
	if !errors.Is(err, ErrSyncManifest) {
		t.Fatal("withdrawn manifest published", err)
	}
	f.seal(t)
	calls = 0
	_, err = syncDirectory(req, func() time.Time {
		calls++
		if calls == 3 {
			changed := clone(t, s.cfg)
			changed.TenantValue = "elsewhere"
			writeJSON(t, s.path, changed)
		}
		return clock
	})
	if !errors.Is(err, ErrSyncBase) {
		t.Fatal("changed config published")
	}
	if after, err := os.ReadFile(s.c.source); err != nil || !bytes.Equal(original, after) {
		t.Fatal("mutated prior directory")
	}
}
