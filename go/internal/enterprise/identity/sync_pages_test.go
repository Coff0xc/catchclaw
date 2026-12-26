package identity

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestDirectorySyncRefusesPartialOrMixedBatches(t *testing.T) {
	s := setup(t)
	_, one := s.login(t, "stable-id-A")
	_, two := s.login(t, "stable-id-B")
	base, err := os.ReadFile(s.c.source)
	if err != nil {
		t.Fatal(err)
	}
	type failure struct {
		name string
		edit func(*syncFixture)
	}
	checks := []failure{
		{"wrong-tenant", func(f *syncFixture) { f.manifest.Scope.TenantID = "other" }},
		{"wrong-client", func(f *syncFixture) { f.manifest.ClientID = "other" }},
		{"wrong-provider", func(f *syncFixture) { f.manifest.Issuer += "/other" }},
		{"wrong-config", func(f *syncFixture) { f.manifest.ConfigDigest = evidence.HashBytes(nil) }},
		{"past", func(f *syncFixture) { f.manifest.AsOf = s.dir.AsOf.Add(-time.Minute) }},
		{"late-version", func(f *syncFixture) { f.manifest.Generation += 3 }},
		{"future", func(f *syncFixture) { f.manifest.AsOf = s.now.Add(time.Minute) }},
		{"expired", func(f *syncFixture) { f.manifest.ExpiresAt = s.now.Add(-time.Second) }},
		{"missing-group", func(f *syncFixture) {
			if err := os.Remove(f.pages[3]); err != nil {
				t.Error(err)
			}
		}},
		{"unknown-file", func(f *syncFixture) { writeBytes(t, filepath.Join(f.request.PagesPath, "other.json"), []byte("{}")) }},
		{"duplicate-pin", func(f *syncFixture) { f.manifest.Pages = append(f.manifest.Pages, f.manifest.Pages[1]) }},
		{"false-member-count", func(f *syncFixture) { f.manifest.MemberCounts["g2"] = 2 }},
		{"missing-membership-count", func(f *syncFixture) { delete(f.manifest.MemberCounts, "g2") }},
		{"gap", func(f *syncFixture) { f.manifest.Pages[1].StartIndex = 3 }},
		{"conflict", func(f *syncFixture) {
			f.manifest.Pages[1].StartIndex = 1
			editPage(t, f, 1, func(p *DirectoryPage[User]) { p.List.StartIndex = 1 })
		}},
		{"partial-group", func(f *syncFixture) {
			editPage(t, f, 2, func(p *DirectoryPage[Group]) { p.List.Resources[0].Members = []Member{} })
		}},
		{"null-members", func(f *syncFixture) {
			editPage(t, f, 2, func(p *DirectoryPage[Group]) { p.List.Resources[0].Members = nil })
			f.manifest.MemberCounts["g1"] = 0
		}},
		{"foreign-user", func(f *syncFixture) {
			editPage(t, f, 2, func(p *DirectoryPage[Group]) { p.List.Resources[0].Members[0].Value = "unknown" })
		}},
		{"nested-group", func(f *syncFixture) {
			editPage(t, f, 2, func(p *DirectoryPage[Group]) { p.List.Resources[0].Members[0].Type = "Group" })
		}},
		{"mixed-generation", func(f *syncFixture) { editPage(t, f, 1, func(p *DirectoryPage[User]) { p.Generation++ }) }},
		{"other-scope", func(f *syncFixture) { editPage(t, f, 1, func(p *DirectoryPage[User]) { p.Scope.Region = "foreign" }) }},
		{"other-batch", func(f *syncFixture) { editPage(t, f, 1, func(p *DirectoryPage[User]) { p.BatchID = "late" }) }},
		{"other-user-total", func(f *syncFixture) { editPage(t, f, 1, func(p *DirectoryPage[User]) { p.List.TotalResults++ }) }},
		{"malformed-page", func(f *syncFixture) { writeBytes(t, f.pages[1], []byte("{")) }},
		{"unknown-key", func(f *syncFixture) {
			raw := rawPage(t, f, 1)
			changed := append([]byte(`{"email":"same@example.invalid",`), raw[1:]...)
			writeBytes(t, f.pages[1], changed)
			f.manifest.Pages[1].Digest = evidence.HashBytes(changed)
		}},
		{"extra-withdrawal", func(f *syncFixture) { f.manifest.WithdrawnUsers = []string{"u2"} }},
	}
	for _, tc := range checks {
		f := newSyncFixture(t, s, deactivateFirst)
		tc.edit(f)
		req := f.seal(t)
		if _, err := SyncDirectory(req); err == nil {
			t.Errorf("accepted %s", tc.name)
		}
		req.Publish, req.ExpectedChanges = true, evidence.HashBytes(nil)
		if _, err := SyncDirectory(req); err == nil {
			t.Errorf("published %s", tc.name)
		}
	}
	now, err := os.ReadFile(s.c.source)
	if err != nil || !bytes.Equal(base, now) {
		t.Fatal("interrupted or invalid batch altered baseline")
	}
	for _, digest := range []string{one, two} {
		if _, ok := s.c.Current(digest, s.policy); !ok {
			t.Fatal("prior session lost")
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(s.path), syncStoreName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid batch left a receipt")
	}
}

func TestDirectorySyncExplicitWithdrawalsAndReorderedPages(t *testing.T) {
	s := setup(t)
	_, one := s.login(t, "stable-id-A")
	_, two := s.login(t, "stable-id-B")
	f := newSyncFixture(t, s, func(d *Directory) {
		d.Groups.Resources = d.Groups.Resources[1:]
		d.Users.Resources = d.Users.Resources[1:]
	})
	if _, err := SyncDirectory(f.request); !errors.Is(err, ErrSyncCoverage) {
		t.Fatal("unannounced omissions", err)
	}
	f.manifest.WithdrawnUsers = []string{"u1"}
	if _, err := SyncDirectory(f.seal(t)); !errors.Is(err, ErrSyncCoverage) {
		t.Fatal("missing group", err)
	}
	f.manifest.WithdrawnGroups = []string{"g1"}
	slices.Reverse(f.manifest.Pages)
	req, r := f.approve(t)
	if len(r.Publication.Changes) != 3 {
		t.Fatal("missing user, group or direct membership withdrawal")
	}
	for _, v := range r.Publication.Changes {
		if v.After != "absent" {
			t.Fatal("unexpected grant")
		}
	}
	for i, path := range f.pages {
		writeBytes(t, filepath.Join(filepath.Dir(path), "again-"+filepath.Base(path)), rawPage(t, f, i))
	}
	published, err := SyncDirectory(req)
	if err != nil || published.ChangeDigest != r.ChangeDigest {
		t.Fatal("repeated delivery not reconciled", err)
	}
	if _, ok := s.c.Current(one, s.policy); ok {
		t.Fatal("withdrawn user authenticated")
	}
	if _, ok := s.c.Current(two, s.policy); !ok {
		t.Fatal("remaining user lost grant")
	}

	removeAll := newSyncFixture(t, s, func(d *Directory) { d.Groups.Resources = []Group{}; d.Users.Resources = []User{} })
	if _, err := SyncDirectory(removeAll.request); !errors.Is(err, ErrSyncCoverage) {
		t.Fatal("empty but undeclared export accepted")
	}
	removeAll.manifest.WithdrawnUsers = []string{"u1", "u2"}
	removeAll.manifest.WithdrawnGroups = []string{"g1", "g2"}
	all, preview := removeAll.approve(t)
	if len(preview.Publication.Changes) != 3 {
		t.Fatal("redeclared absences generated duplicate changes")
	}
	if _, err := SyncDirectory(all); err != nil {
		t.Fatal(err)
	}
	if grants, err := s.c.Eligible(s.policy); err != nil || len(grants) != 0 {
		t.Fatal("explicitly withdrawn grants remain")
	}
}

func TestDirectorySyncBrokerAndPriorWindow(t *testing.T) {
	s := setupBroker(t)
	old, other := s.brokerLogin(t, 0), s.brokerLogin(t, 1)
	f := newSyncFixture(t, s, nil)
	row := &f.manifest.Broker.Bindings[0]
	row.ProviderID = f.manifest.Broker.Bindings[1].ProviderID
	if _, err := SyncDirectory(f.seal(t)); !errors.Is(err, ErrSyncCoverage) {
		t.Fatal("provider alias")
	}
	f = newSyncFixture(t, s, func(d *Directory) { d.AsOf = s.now; d.Broker.Bindings[0].LogoutThrough = s.now.Unix() })
	req, r := f.approve(t)
	if len(r.Publication.Changes) != 1 || r.Publication.Changes[0].Kind != "logout" {
		t.Fatal("missing broker logout")
	}
	if _, err := SyncDirectory(req); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.c.Current(old, s.policy); ok {
		t.Fatal("broker revocation ignored")
	}
	if _, ok := s.c.Current(other, s.policy); !ok {
		t.Fatal("sibling broker lost grant")
	}
	back := newSyncFixture(t, s, func(d *Directory) { d.AsOf = s.now })
	if _, err := SyncDirectory(back.request); !errors.Is(err, ErrSyncCoverage) {
		t.Fatal("logout cutoff regression", err)
	}

	fresh := setup(t)
	fresh.dir.AsOf = fresh.now.Add(-time.Hour)
	fresh.dir.ExpiresAt = fresh.now.Add(-time.Minute)
	writeJSON(t, fresh.c.source, fresh.dir)
	if _, err := Open(fresh.path, fresh.cfg.Scope); !errors.Is(err, ErrDirectory) {
		t.Fatal("expired baseline opened")
	}
	if v, err := DirectoryStatus(fresh.path, fresh.cfg.Scope); err != nil || v.State != "expired" {
		t.Fatal("expiry hidden")
	}
	recovery := newSyncFixture(t, fresh, deactivateFirst)
	approved, _ := recovery.approve(t)
	if _, err := SyncDirectory(approved); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(fresh.path, fresh.cfg.Scope); err != nil {
		t.Fatal("current replacement could not open", err)
	}
}
