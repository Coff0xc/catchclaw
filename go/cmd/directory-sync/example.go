package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func exampleList[T any](rows ...T) identity.List[T] {
	return identity.List[T]{Schemas: []string{identity.ListSchema}, StartIndex: 1,
		TotalResults: len(rows), ItemsPerPage: len(rows), Resources: rows}
}

func addExamplePages[T any](m *identity.DirectoryManifest, kind string, rows []T, files map[string][]byte) error {
	for i, row := range rows {
		list := exampleList(row)
		list.TotalResults, list.StartIndex = len(rows), i+1
		page := identity.DirectoryPage[T]{Schema: identity.SyncPageSchema, ExportVersion: m.ExportVersion, Kind: kind, List: list}
		raw, err := json.Marshal(page)
		if err != nil {
			return err
		}
		// Purposely deliver out of order and deliver the first User twice.
		files["pages/"+kind+[]string{"-b.json", "-a.json"}[i]] = raw
		if kind == "users" && i == 0 {
			files["pages/duplicate.json"] = raw
		}
		m.Pages = append(m.Pages, identity.PageReference{Kind: kind, StartIndex: i + 1, Items: 1, Digest: evidence.HashBytes(raw)})
	}
	return nil
}

func createExample(name string) (string, error) {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || strings.ContainsAny(name, `:\/`) || strings.HasPrefix(name, ".") {
		return "", identity.ErrSyncScope
	}
	now := time.Now().UTC().Truncate(time.Second)
	const issuer = "https://broker.example.invalid/tenant-a"
	cfg := identity.Config{
		Schema: identity.ConfigSchema, Scope: identity.Scope{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim"},
		Issuer: issuer, ClientID: "catchclaw-desktop", AuthorizationURL: issuer + "/authorize", TokenURL: issuer + "/token",
		JWKSURL: issuer + "/keys", TenantClaim: "tid", TenantValue: "tenant-a", Directory: "directory.json",
		Users:  []identity.Binding{{Subject: "sub-01", UserID: "u-01", Account: "local-operator"}, {Subject: "sub-02", UserID: "u-02", Account: "local-admin"}},
		Groups: []identity.RoleBinding{{GroupID: "g-ops", Role: "operator"}, {GroupID: "g-admin", Role: "admin"}},
	}
	user := func(id string) identity.User {
		return identity.User{Schemas: []string{identity.UserSchema}, ID: id, Active: true}
	}
	group := func(id, uid string) identity.Group {
		return identity.Group{Schemas: []string{identity.GroupSchema}, ID: id,
			Members: []identity.Member{{Value: uid, Type: "User"}}}
	}
	d := identity.Directory{Schema: identity.DirectorySchema, Scope: cfg.Scope, Issuer: issuer, TenantValue: cfg.TenantValue,
		Generation: 1, AsOf: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Complete: true,
		Users: exampleList(user("u-01"), user("u-02")), Groups: exampleList(group("g-ops", "u-01"), group("g-admin", "u-02"))}
	files := map[string][]byte{}
	var err error
	files["identity.json"], err = json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	files["directory.json"], err = json.Marshal(d)
	if err != nil {
		return "", err
	}
	configID, err := evidence.HashValue(cfg)
	if err != nil {
		return "", err
	}
	baseID, err := evidence.HashValue(d)
	if err != nil {
		return "", err
	}
	m := identity.DirectoryManifest{Schema: identity.SyncManifestSchema, ExportVersion: identity.ExportVersion{
		BatchID: "demo-deactivate-2", Scope: cfg.Scope, Issuer: issuer, ClientID: cfg.ClientID, TenantClaim: cfg.TenantClaim,
		TenantValue: cfg.TenantValue, ConfigDigest: configID, BaseDigest: baseID, Generation: 2, AsOf: now, ExpiresAt: now.Add(time.Hour)},
		UserCount: 2, GroupCount: 2, MemberCounts: map[string]int{"g-ops": 0, "g-admin": 1}, WithdrawnUsers: []string{}, WithdrawnGroups: []string{}}
	d.Users.Resources[0].Active = false
	d.Groups.Resources[0].Members = []identity.Member{}
	if err := addExamplePages(&m, "users", d.Users.Resources, files); err != nil {
		return "", err
	}
	if err := addExamplePages(&m, "groups", d.Groups.Resources, files); err != nil {
		return "", err
	}
	files["manifest.json"], err = json.Marshal(m)
	if err != nil {
		return "", err
	}

	// A demo is always created in a new private child, never merged into
	// an existing workspace, page inbox, or identity configuration.
	if err := os.Mkdir(name, 0700); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(name)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if err := root.Mkdir("pages", 0700); err != nil {
		return "", err
	}
	for path, raw := range files {
		f, err := root.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return "", err
		}
		n, err := f.Write(raw)
		if e := f.Close(); err != nil || e != nil || n != len(raw) {
			return "", identity.ErrSyncPublish
		}
	}
	return evidence.HashBytes(files["manifest.json"]), nil
}
