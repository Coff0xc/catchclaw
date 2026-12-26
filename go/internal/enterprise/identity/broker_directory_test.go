package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBrokerConfigurationAndProjection(t *testing.T) {
	s := setupBroker(t)
	for _, edit := range []func(*Config){
		func(c *Config) { c.Schema = ConfigSchema },
		func(c *Config) { c.Schema = "unrecognized" },
		func(c *Config) { c.Broker = nil },
		func(c *Config) { c.Broker = c.Broker[:1] },
		func(c *Config) { c.Broker[1].ProviderID = c.Broker[0].ProviderID },
		func(c *Config) { c.Broker[1].Subject = c.Broker[0].Subject },
		func(c *Config) { c.Broker[0].ProviderID = "" },
		func(c *Config) { c.Broker[0].UpstreamSubject = "a@example.invalid" },
		func(c *Config) { c.Broker[0].UpstreamSubject = "display name" },
		func(c *Config) { c.TenantClaim = providerClaim },
		func(c *Config) { c.TenantClaim = strings.ToUpper(upstreamClaim) },
	} {
		cfg := clone(t, s.cfg)
		edit(&cfg)
		writeJSON(t, s.path, cfg)
		if _, err := Open(s.path, s.cfg.Scope); !errors.Is(err, ErrConfig) {
			t.Fatalf("invalid broker accepted: %v", err)
		}
	}
	writeJSON(t, s.path, s.cfg)
	if _, err := Open(s.path, Scope{"another-tenant", "eu", "demo"}); !errors.Is(err, ErrConfig) {
		t.Fatal("wrong workspace")
	}
	one, two := s.brokerLogin(t, 0), s.brokerLogin(t, 1)
	version := s.c.Version()
	for _, edit := range []func(*Directory){
		func(d *Directory) { d.Schema = DirectorySchema },
		func(d *Directory) { d.Broker = nil },
		func(d *Directory) { d.Scope.Region = "another-region" },
		func(d *Directory) { d.Scope.Environment = "another-environment" },
		func(d *Directory) { d.Scope.TenantID = "another-tenant" },
		func(d *Directory) { d.TenantValue = "another-tenant" },
		func(d *Directory) { d.Issuer += "/other" },
		func(d *Directory) { d.Broker.ClientID = "other-client" },
		func(d *Directory) { d.Broker.TenantClaim = "wrong" },
		func(d *Directory) { d.Broker.Bindings = d.Broker.Bindings[:1] },
		func(d *Directory) { d.Broker.Bindings[1] = d.Broker.Bindings[0] },
		func(d *Directory) { d.Broker.Bindings[0].UserID = "u2" },
		func(d *Directory) { d.Broker.Bindings[0].ProviderID = "provider-B" },
		func(d *Directory) { d.Broker.Bindings[0].Subject = "stable-id-B" },
		func(d *Directory) { d.Broker.Bindings[0].UpstreamSubject = "other-employee" },
		func(d *Directory) { d.Broker.Bindings[0].LogoutThrough = -1 },
		func(d *Directory) { d.Broker.Bindings[0].LogoutThrough = d.AsOf.Unix() + 1 },
		func(d *Directory) { d.AsOf = s.now.Add(time.Second) },
		func(d *Directory) { d.AsOf = s.dir.AsOf.Add(-time.Second) },
		func(d *Directory) { d.Complete = false },
	} {
		s.publish(t, func(d *Directory) {
			d.AsOf = s.now
			d.Broker.Bindings[0].LogoutThrough = d.AsOf.Unix()
			edit(d)
		})
		if _, ok := s.c.Current(one, s.policy); ok || s.c.Version() != version {
			t.Fatal("invalid projection used")
		}
		writeJSON(t, s.c.source, s.dir)
		for _, id := range []string{one, two} {
			if _, ok := s.c.Current(id, s.policy); !ok {
				t.Fatal("invalid projection retired a session")
			}
		}
	}
	raw, err := json.Marshal(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"", `,"logout_through":null`, `,"logout_through":0,"logout_through":0`, `,"Logout_Through":0`} {
		updated := bytes.Replace(raw, []byte(`,"logout_through":0`), []byte(change), 1)
		if bytes.Equal(raw, updated) {
			t.Fatal("missing test field")
		}
		writeBytes(t, s.c.source, updated)
		if _, err := Open(s.path, s.cfg.Scope); !errors.Is(err, ErrDirectory) {
			t.Fatal("ambiguous logout accepted", err)
		}
	}
	writeJSON(t, s.c.source, s.dir)
	changed := clone(t, s.cfg)
	changed.Broker[0].ProviderID = "replacement"
	writeJSON(t, s.path, changed)
	if _, ok := s.c.Current(one, s.policy); ok {
		t.Fatal("configuration changed in place")
	}
	writeJSON(t, s.path, s.cfg)
	if _, ok := s.c.Current(two, s.policy); ok || len(s.c.sessions) != 0 {
		t.Fatal("reload resurrected old configuration")
	}
}

func TestBrokerClockAndLogoutRollback(t *testing.T) {
	s := setupBroker(t)
	one, two := s.brokerLogin(t, 0), s.brokerLogin(t, 1)
	cutoff := s.now.Unix()
	s.dir.AsOf = s.now
	s.dir.Broker.Bindings[0].LogoutThrough = cutoff
	s.publish(t, nil)
	if _, ok := s.c.Current(one, s.policy); ok {
		t.Fatal("receipt ignored")
	}
	v := s.c.Version()
	s.now = s.now.Add(10 * time.Second)
	fresh := s.brokerLogin(t, 0)
	s.publish(t, func(d *Directory) { d.AsOf = s.now; d.Broker.Bindings[0].LogoutThrough-- })
	if _, ok := s.c.Current(two, s.policy); ok || s.c.Version() != v {
		t.Fatal("new generation rolled back a cutoff")
	}
	s.publish(t, nil)
	s.now = s.now.Add(-time.Second) // still later than the snapshot's as_of
	if _, ok := s.c.Current(fresh, s.policy); ok {
		t.Fatal("wall-clock rollback")
	}
	if _, err := s.c.Begin(testHost); !errors.Is(err, ErrDirectory) {
		t.Fatal("clock rollback allowed login")
	}
	s.now = s.now.Add(time.Second)
	if _, ok := s.c.Current(fresh, s.policy); !ok {
		t.Fatal("clock recovery failed")
	}
	if _, ok := s.c.Current(one, s.policy); ok {
		t.Fatal("clock recovery revived old login")
	}
	if _, ok := s.c.Current(two, s.policy); !ok {
		t.Fatal("sibling revoked")
	}

	before := DirectoryVersion{AsOf: time.Unix(20, 0).UTC(), BrokerLogouts: "1,10"}
	for _, serialized := range []string{"", "0,10", "1,9", "1", "1,10,0", "1,21", "1,010", "1,,10", "-1,10", "1,+10", "one,ten", strings.Repeat("0,", maxAccounts) + "0", strings.Repeat("1", 13*maxAccounts+1)} {
		next := before
		next.BrokerLogouts = serialized
		if next.PreservesBrokerLogouts(before) {
			t.Fatal("invalid or stale broker bookmark")
		}
	}
	next := before
	next.BrokerLogouts = "1,11"
	if !next.PreservesBrokerLogouts(before) || !next.PreservesBrokerLogouts(next) {
		t.Fatal("new logout not accepted")
	}
}
