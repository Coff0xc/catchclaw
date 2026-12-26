package workbench

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func workbenchDirectoryPage[T any](t *testing.T, folder, kind string, v identity.ExportVersion, list identity.List[T]) identity.PageReference {
	t.Helper()
	raw, err := json.Marshal(identity.DirectoryPage[T]{Schema: identity.SyncPageSchema, ExportVersion: v, Kind: kind, List: list})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, kind+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return identity.PageReference{Kind: kind, StartIndex: list.StartIndex, Items: list.ItemsPerPage, Digest: evidence.HashBytes(raw)}
}

func directoryDelivery(t *testing.T, f *identityFixture) identity.SyncRequest {
	t.Helper()
	path := filepath.Join(filepath.Dir(f.policy), "identity.json")
	cursor, err := identity.DirectoryStatus(path, f.cfg.Scope)
	if err != nil {
		t.Fatal(err)
	}
	m := identity.DirectoryManifest{Schema: identity.SyncManifestSchema, ExportVersion: identity.ExportVersion{
		Scope: f.cfg.Scope, Issuer: f.cfg.Issuer, ClientID: f.cfg.ClientID, TenantClaim: f.cfg.TenantClaim, TenantValue: f.cfg.TenantValue,
		ConfigDigest: cursor.ConfigDigest, BaseDigest: cursor.DirectoryDigest, Generation: cursor.Generation + 1,
		AsOf: f.dir.AsOf.Add(10 * time.Second), ExpiresAt: f.dir.ExpiresAt, BatchID: "workbench-test"},
		UserCount: f.dir.Users.TotalResults, GroupCount: f.dir.Groups.TotalResults,
		WithdrawnUsers: []string{}, WithdrawnGroups: []string{}, MemberCounts: map[string]int{}, Broker: f.dir.Broker}
	for _, g := range f.dir.Groups.Resources {
		m.MemberCounts[g.ID] = len(g.Members)
	}
	pages := t.TempDir()
	m.Pages = []identity.PageReference{
		workbenchDirectoryPage(t, pages, "groups", m.ExportVersion, f.dir.Groups),
		workbenchDirectoryPage(t, pages, "users", m.ExportVersion, f.dir.Users),
	}
	manifest := filepath.Join(t.TempDir(), "manifest.json")
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return identity.SyncRequest{Scope: f.cfg.Scope, ConfigPath: path, ManifestPath: manifest, ManifestDigest: evidence.HashBytes(raw), PagesPath: pages}
}

func TestDirectorySyncLiveWorkbench(t *testing.T) {
	for _, kind := range []string{"deactivation", "group-removal"} {
		t.Run(kind, func(t *testing.T) {
			f, _, operator := brokerFixture(t)
			op, admin := f.login(t, "operator"), f.login(t, "admin")
			if f.request("POST", "/api/sample", op, "", nil).Code != 200 {
				t.Fatal("base operator")
			}
			sequence := f.s.read().sequence
			if kind == "deactivation" {
				f.dir.Users.Resources[operator].Active = false
			} else {
				f.dir.Groups.Resources[operator].Members = []identity.Member{}
			}
			wrong := directoryDelivery(t, f)
			wrong.Scope.TenantID = "other"
			if _, err := identity.SyncDirectory(wrong); !errors.Is(err, identity.ErrSyncScope) {
				t.Fatal("wrong tenant")
			}
			b := &f.dir.Broker.Bindings[operator]
			b.ProviderID = "same-username-elsewhere"
			if _, err := identity.SyncDirectory(directoryDelivery(t, f)); !errors.Is(err, identity.ErrSyncCoverage) {
				t.Fatal("different provider matched")
			}
			b.ProviderID = f.cfg.Broker[operator].ProviderID
			req := directoryDelivery(t, f)
			plan, err := identity.SyncDirectory(req)
			if err != nil || plan.Generation != 2 || plan.Publication == nil {
				t.Fatal("missing plan", err)
			}
			req.Publish, req.ExpectedChanges = true, plan.ChangeDigest
			groups := filepath.Join(req.PagesPath, "groups.json")
			raw, err := os.ReadFile(groups)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(groups); err != nil {
				t.Fatal(err)
			}
			if _, err := identity.SyncDirectory(req); !errors.Is(err, identity.ErrSyncPage) {
				t.Fatal("partial batch")
			}
			if f.request("GET", "/api/session", op, "", nil).Code != 200 || f.s.access.directory.Version().Generation != 1 {
				t.Fatal("an uncommitted batch changed a session")
			}
			if err := os.WriteFile(groups, raw, 0600); err != nil {
				t.Fatal(err)
			}
			published, err := identity.SyncDirectory(req)
			if err != nil || published.State != "published" {
				t.Fatal("publish", err)
			}
			if f.request("POST", "/api/sample", op, "", nil).Code != 401 || f.s.read().sequence != sequence {
				t.Fatal("old operator wrote after revocation")
			}
			if f.request("GET", "/api/session", admin, "", nil).Code != 200 || f.s.access.directory.Version().Digest != published.DirectoryDigest {
				t.Fatal("administrator or live directory generation")
			}
			f.rejectBrokerLogin(t)
			f.close(t)
			f.openBroker(t)
			f.rejectBrokerLogin(t)
			if f.request("GET", "/api/session", admin, "", nil).Code != 401 {
				t.Fatal("restart restored a bearer")
			}
			current := f.login(t, "admin")
			if f.request("GET", "/api/audit/export", current, "", nil).Code != 200 {
				t.Fatal("fresh administrator lost access")
			}
			r, err := identity.SyncDirectory(req)
			if err != nil || r.State != "already_published" || r.ChangeDigest != plan.ChangeDigest {
				t.Fatal("duplicate after restart")
			}
		})
	}
}
