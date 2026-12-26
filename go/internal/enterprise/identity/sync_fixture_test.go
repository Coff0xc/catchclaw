package identity

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type syncFixture struct {
	request  SyncRequest
	manifest DirectoryManifest
	pages    []string
}

func (f *syncFixture) seal(t *testing.T) SyncRequest {
	t.Helper()
	raw, err := json.Marshal(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	writeBytes(t, f.request.ManifestPath, raw)
	f.request.ManifestDigest = evidence.HashBytes(raw)
	return f.request
}

func testPages[T any](t *testing.T, f *syncFixture, kind string, rows []T) {
	t.Helper()
	count := len(rows)
	for i := 0; i < max(count, 1); i++ {
		part := rows[i:min(i+1, count)]
		p := DirectoryPage[T]{Schema: SyncPageSchema, ExportVersion: f.manifest.ExportVersion, Kind: kind,
			List: List[T]{Schemas: []string{ListSchema}, TotalResults: count, ItemsPerPage: len(part), StartIndex: i + 1, Resources: part}}
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(f.request.PagesPath, kind+strconv.Itoa(count-i)+".json")
		writeBytes(t, path, b)
		f.pages = append(f.pages, path)
		f.manifest.Pages = append(f.manifest.Pages, PageReference{Kind: kind, StartIndex: i + 1, Items: len(part), Digest: evidence.HashBytes(b)})
	}
}

func newSyncFixture(t *testing.T, s *synthetic, edit func(*Directory)) *syncFixture {
	t.Helper()
	current, err := DirectoryStatus(s.path, s.cfg.Scope)
	if err != nil {
		t.Fatal(err)
	}
	d := clone(t, s.dir)
	d.Generation = current.Generation + 1
	d.AsOf = s.now.Add(-time.Second)
	d.ExpiresAt = d.AsOf.Add(time.Hour)
	if edit != nil {
		edit(&d)
	}
	manifest := DirectoryManifest{Schema: SyncManifestSchema, ExportVersion: ExportVersion{
		BatchID: "workspace-" + strconv.FormatUint(d.Generation, 10), Scope: d.Scope, Issuer: d.Issuer, ClientID: s.cfg.ClientID,
		TenantClaim: s.cfg.TenantClaim, TenantValue: d.TenantValue, ConfigDigest: current.ConfigDigest, BaseDigest: current.DirectoryDigest,
		Generation: d.Generation, AsOf: d.AsOf, ExpiresAt: d.ExpiresAt},
		UserCount: len(d.Users.Resources), GroupCount: len(d.Groups.Resources), MemberCounts: map[string]int{},
		WithdrawnUsers: []string{}, WithdrawnGroups: []string{}, Broker: d.Broker}
	for _, g := range d.Groups.Resources {
		manifest.MemberCounts[g.ID] = len(g.Members)
	}
	f := &syncFixture{request: SyncRequest{Scope: s.cfg.Scope, ConfigPath: s.path, ManifestPath: filepath.Join(t.TempDir(), "manifest.json"), PagesPath: t.TempDir()}, manifest: manifest}
	testPages(t, f, "users", d.Users.Resources)
	testPages(t, f, "groups", d.Groups.Resources)
	f.seal(t)
	return f
}

func (f *syncFixture) approve(t *testing.T) (SyncRequest, SyncResult) {
	t.Helper()
	req := f.seal(t)
	preview, err := SyncDirectory(req)
	if err != nil || preview.State != "preview" || preview.Publication == nil || !exactDigest(preview.ChangeDigest) {
		t.Fatal("preview failed", err)
	}
	req.Publish = true
	req.ExpectedChanges = preview.ChangeDigest
	return req, preview
}

func rawPage(t *testing.T, f *syncFixture, index int) []byte {
	t.Helper()
	raw, err := os.ReadFile(f.pages[index])
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func editPage[T any](t *testing.T, f *syncFixture, index int, change func(*DirectoryPage[T])) {
	t.Helper()
	var page DirectoryPage[T]
	if err := json.Unmarshal(rawPage(t, f, index), &page); err != nil {
		t.Fatal(err)
	}
	change(&page)
	writeJSON(t, f.pages[index], page)
	f.manifest.Pages[index].Digest = evidence.HashBytes(rawPage(t, f, index))
}

func deactivateFirst(d *Directory) { d.Users.Resources[0].Active = false }
