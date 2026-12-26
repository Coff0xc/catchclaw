package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func clone[T any](t *testing.T, v T) T {
	t.Helper()
	var out T
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (s *synthetic) publish(t *testing.T, mutate func(*Directory)) {
	t.Helper()
	d := clone(t, s.dir)
	d.Generation = s.c.generation + 1
	if mutate != nil {
		mutate(&d)
	}
	writeJSON(t, s.c.source, d)
}

func TestRealmAndConfiguration(t *testing.T) {
	s := setup(t)
	realm := s.c.Realm()
	expect, err := evidence.HashValue(map[string]any{
		"issuer": s.cfg.Issuer, "client_id": s.cfg.ClientID, "scope": s.cfg.Scope, "tenant_claim": s.cfg.TenantClaim, "tenant_value": s.cfg.TenantValue,
	})
	if err != nil || realm != expect || !evidence.IsHash(realm) {
		t.Fatal("unstable workspace binding")
	}
	for _, change := range []struct {
		same bool
		edit func(*Config)
	}{
		{true, func(c *Config) { c.Users[0].Subject = "another" }},
		{true, func(c *Config) { c.Groups[0].Role = "admin" }},
		{true, func(c *Config) { c.Directory = "moved.json" }},
		{true, func(c *Config) { c.TokenURL += "/v2" }},
		{false, func(c *Config) { c.Scope.Region = "other" }},
		{false, func(c *Config) { c.Scope.Environment = "other" }},
		{false, func(c *Config) { c.Scope.TenantID = "other" }},
		{false, func(c *Config) { c.Issuer += "/new" }},
		{false, func(c *Config) { c.ClientID = "other" }},
		{false, func(c *Config) { c.TenantClaim = "alternate" }},
		{false, func(c *Config) { c.TenantValue = "other" }},
	} {
		cfg := clone(t, s.cfg)
		change.edit(&cfg)
		d := s.dir
		d.Scope, d.TenantValue, d.Issuer = cfg.Scope, cfg.TenantValue, cfg.Issuer
		path := filepath.Join(t.TempDir(), "new.json")
		writeJSON(t, path, cfg)
		writeJSON(t, cfg.source(path), d)
		c, err := Open(path, cfg.Scope)
		if err != nil || (c.Realm() == realm) != change.same {
			t.Fatalf("unexpected realm comparison, expected equal=%v, err=%v", change.same, err)
		}
	}
	if s.provider.calls.Load() != 0 {
		t.Fatal("opened network while reading realm")
	}
	_, digest := s.login(t, "stable-id-A")
	start, _ := s.callback(t, nil, nil)
	changed := clone(t, s.cfg)
	changed.Users[0].Subject = "changed"
	writeJSON(t, s.path, changed)
	if _, ok := s.c.Current(digest, s.policy); ok {
		t.Fatal("changed configuration")
	}
	writeJSON(t, s.path, s.cfg)
	if _, err := s.c.Eligible(s.policy); !errors.Is(err, ErrConfig) {
		t.Fatal("configuration reset without restart")
	}
	if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); err == nil {
		t.Fatal("old flow survived configuration change")
	}
	fresh, err := Open(s.path, s.cfg.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fresh.Current(digest, s.policy); ok {
		t.Fatal("old token survived restart")
	}
}

func TestRejectConfigurationAliases(t *testing.T) {
	s := setup(t)
	for _, edit := range []func(*Config){
		func(c *Config) { c.Schema = "unsupported" },
		func(c *Config) { c.Scope.Region = "other" },
		func(c *Config) { c.TenantClaim = "sub" },
		func(c *Config) { c.TenantClaim = "Email" },
		func(c *Config) { c.TenantValue = "" },
		func(c *Config) { c.ClientID = "a b" },
		func(c *Config) { c.Users[0].Subject = "person@example.invalid" },
		func(c *Config) { c.Users[1].Subject = c.Users[0].Subject },
		func(c *Config) { c.Users[1].Account = c.Users[0].Account },
		func(c *Config) { c.Users[1].UserID = c.Users[0].UserID },
		func(c *Config) { c.Groups[1].GroupID = c.Groups[0].GroupID },
		func(c *Config) { c.Groups[1].GroupID = c.Users[0].UserID },
		func(c *Config) { c.Groups[1].Role = "root" },
		func(c *Config) { c.Groups = nil },
		func(c *Config) { c.Directory = "../other.json" },
		func(c *Config) { c.Directory = "d.json:stream" },
		func(c *Config) { c.Directory = "." },
		func(c *Config) { c.JWKSURL = "https://other.invalid/keys" },
		func(c *Config) { c.TokenURL = c.JWKSURL },
		func(c *Config) { c.AuthorizationURL += "?redirect=untrusted" },
		func(c *Config) { c.AuthorizationURL += "#other" },
		func(c *Config) { c.TokenURL += "/../redirect" },
		func(c *Config) { c.TokenURL += "/%2F" },
		func(c *Config) { c.Issuer = strings.Replace(c.Issuer, "https://", "http://", 1) },
		func(c *Config) { c.TokenURL = strings.Replace(c.TokenURL, "https://", "https://user@", 1) },
		func(c *Config) { c.Issuer = "https://idp.invalid:65536" },
	} {
		cfg := clone(t, s.cfg)
		edit(&cfg)
		if cfg.valid(s.cfg.Scope) {
			t.Fatal("invalid configuration accepted")
		}
	}
	raw, err := json.Marshal(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range [][]byte{
		nil,
		append(slices.Clone(raw), ']'),
		append(slices.Clone(raw), raw...),
		bytes.Replace(raw, []byte(`"users"`), []byte(`"Users"`), 1),
		bytes.Replace(raw, []byte("{"), []byte(`{"users":[],`), 1),
		bytes.Replace(raw, []byte("{"), []byte(`{"secret":"private",`), 1),
		bytes.Repeat([]byte(" "), maxConfigBytes+1),
	} {
		writeBytes(t, s.path, in)
		if _, err := Open(s.path, s.cfg.Scope); !errors.Is(err, ErrConfig) {
			t.Fatal("ambiguous document accepted")
		}
	}
	if _, err := Open(t.TempDir(), s.cfg.Scope); !errors.Is(err, ErrConfig) {
		t.Fatal("directory accepted")
	}
	if s.provider.calls.Load() != 0 {
		t.Fatal("invalid config contacted provider")
	}
}

func TestDirectoryCompleteness(t *testing.T) {
	s := setup(t)
	_, digest := s.login(t, "stable-id-A")
	for _, edit := range []func(*Directory){
		func(d *Directory) { d.Complete = false },
		func(d *Directory) { d.Scope.Environment = "production" },
		func(d *Directory) { d.Scope.Region = "other" },
		func(d *Directory) { d.Scope.TenantID = "other" },
		func(d *Directory) { d.TenantValue = "other" },
		func(d *Directory) { d.Issuer = "https://other.invalid" },
		func(d *Directory) { d.Generation = 0 },
		func(d *Directory) { d.Generation = 1 << 53 },
		func(d *Directory) { d.AsOf = d.AsOf.Add(-time.Second) },
		func(d *Directory) { d.AsOf = s.now.Add(time.Second) },
		func(d *Directory) { d.ExpiresAt = s.now },
		func(d *Directory) { d.ExpiresAt = d.AsOf.Add(24*time.Hour + time.Second) },
		func(d *Directory) { d.Schema = "other" },
		func(d *Directory) { d.Users.StartIndex = 2 },
		func(d *Directory) { d.Groups.ItemsPerPage = 20 },
		func(d *Directory) { d.Users.TotalResults = 3 },
		func(d *Directory) { d.Users.Schemas = nil },
		func(d *Directory) { d.Users.Resources[0].Schemas = []string{GroupSchema} },
		func(d *Directory) { d.Users.Resources[0].ID = d.Users.Resources[1].ID },
		func(d *Directory) { d.Groups.Resources[0].ID = d.Groups.Resources[1].ID },
		func(d *Directory) { d.Groups.Resources[0].ID = d.Users.Resources[0].ID },
		func(d *Directory) { d.Groups.Resources[0].Members[0].Type = "Group" },
		func(d *Directory) { d.Groups.Resources[0].Members[0].Value = "missing" },
		func(d *Directory) {
			d.Groups.Resources[0].Members = append(d.Groups.Resources[0].Members, Member{"u1", "User"})
		},
		func(d *Directory) { d.Groups.Resources[0].Members = nil },
	} {
		s.publish(t, edit)
		if _, err := s.c.Eligible(s.policy); !errors.Is(err, ErrDirectory) {
			t.Fatalf("incomplete directory returned %v", err)
		}
		if _, grants, ok := s.c.Authorize(digest, s.policy); ok || grants != nil {
			t.Fatal("directory error exposed eligible recipients")
		}
		if s.c.generation != 1 || len(s.c.sessions) != 1 {
			t.Fatal("invalid snapshot mistaken for deprovisioning")
		}
	}
	raw, err := json.Marshal(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`,"active":true`), nil, 1),
		bytes.Replace(raw, []byte(`"active":true`), []byte(`"active":false,"active":true`), 1),
		bytes.Replace(raw, []byte(`"Resources"`), []byte(`"resources"`), 1),
		bytes.Replace(raw, []byte(`"id":"u1"`), []byte(`"id":"u1","displayName":"unused"`), 1),
		bytes.Repeat([]byte("x"), maxDirectoryBytes+1),
	} {
		writeBytes(t, s.c.source, bad)
		if _, ok := s.c.Current(digest, s.policy); ok {
			t.Fatal("accepted incomplete directory field")
		}
	}
	if err := os.Remove(s.c.source); err != nil {
		t.Fatal(err)
	}
	if _, err = s.c.Begin(testHost); !errors.Is(err, ErrDirectory) {
		t.Fatal("began login without a directory")
	}
	s.publish(t, nil)
	if _, ok := s.c.Current(digest, s.policy); !ok {
		t.Fatal("valid full replacement must end a temporary pause")
	}
}

func TestAntiRollbackAndConflict(t *testing.T) {
	s := setup(t)
	_, digest := s.login(t, "stable-id-A")
	s.publish(t, nil)
	if _, ok := s.c.Current(digest, s.policy); !ok {
		t.Fatal("new valid snapshot")
	}
	writeJSON(t, s.c.source, s.dir)
	if _, err := s.c.Eligible(s.policy); !errors.Is(err, ErrDirectory) {
		t.Fatal("accepted rollback")
	}
	current := clone(t, s.dir)
	current.Generation = 2
	raw, err := json.MarshalIndent(current, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeBytes(t, s.c.source, raw)
	if _, ok := s.c.Current(digest, s.policy); !ok {
		t.Fatal("format-only change")
	}
	changed := clone(t, current)
	changed.Users.Resources[0].Active = false
	writeJSON(t, s.c.source, changed)
	if _, ok := s.c.Current(digest, s.policy); ok {
		t.Fatal("same version replacement")
	}
	writeJSON(t, s.c.source, current)
	if _, err := s.c.Eligible(s.policy); !errors.Is(err, ErrDirectory) {
		t.Fatal("conflict reset without a new version")
	}
	s.publish(t, nil)
	if grants, err := s.c.Eligible(s.policy); err != nil || len(grants) != 2 {
		t.Fatal("new version did not restore eligibility")
	}
	if _, ok := s.c.Current(digest, s.policy); ok {
		t.Fatal("stale token after conflict")
	}
}
