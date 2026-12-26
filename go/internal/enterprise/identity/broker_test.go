package identity

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func setupBroker(t *testing.T) *synthetic {
	t.Helper()
	s := setup(t)
	s.cfg.Schema = BrokerConfigSchema
	s.dir.Schema = BrokerDirectorySchema
	s.dir.Broker = &BrokerSnapshot{ClientID: s.cfg.ClientID, TenantClaim: s.cfg.TenantClaim}
	for i, u := range s.cfg.Users {
		// Same stable value from two different upstream identity providers.
		b := BrokerBinding{Subject: u.Subject, ProviderID: []string{"provider-A", "provider-B"}[i], UpstreamSubject: "employee-42"}
		s.cfg.Broker = append(s.cfg.Broker, b)
		s.dir.Broker.Bindings = append(s.dir.Broker.Bindings, BrokerRow{BrokerBinding: b, UserID: u.UserID})
	}
	writeJSON(t, s.path, s.cfg)
	writeJSON(t, s.c.source, s.dir)
	c, err := OpenWithRoots(s.path, s.cfg.Scope, s.roots)
	if err != nil || c.Realm() == s.c.Realm() || !evidence.IsHash(c.Realm()) {
		t.Fatal("broker workspace requires a separate realm", err)
	}
	s.c = c
	s.now = time.Now().UTC().Truncate(time.Second)
	s.c.now = func() time.Time { return s.now }
	return s
}

func (s *synthetic) brokerFlow(t *testing.T, i int, edit func(map[string]any)) Start {
	t.Helper()
	b := s.cfg.Broker[i]
	start, _ := s.callback(t, func(m map[string]any) {
		m["name"], m["email"], m["role"] = "Shared Name", "shared@example.invalid", "admin"
		m["sub"], m[providerClaim], m[upstreamClaim] = b.Subject, b.ProviderID, b.UpstreamSubject
		m["auth_time"] = s.now.Unix()
		if edit != nil {
			edit(m)
		}
	}, nil)
	return start
}

func (s *synthetic) brokerLogin(t *testing.T, i int) string {
	t.Helper()
	start := s.brokerFlow(t, i, nil)
	x, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy)
	u := s.policy.Accounts[i]
	if err != nil || x.Grant.Name != u.Name || x.Grant.Role != u.Role || x.Token == "" {
		t.Fatal("broker account or grant", err)
	}
	return evidence.HashBytes([]byte(x.Token))
}

func (s *synthetic) brokerDeny(t *testing.T, start Start) {
	t.Helper()
	x, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy)
	if !errors.Is(err, ErrDenied) || x != (Session{}) {
		t.Fatal("ambiguous or retired identity accepted", err)
	}
}

func TestBrokerSignedIdentityAndIssuerIsolation(t *testing.T) {
	a, b := setupBroker(t), setupBroker(t)
	if a.cfg.Issuer == b.cfg.Issuer || a.c.Realm() == b.c.Realm() {
		t.Fatal("issuers share identity")
	}
	one, two, foreign := a.brokerLogin(t, 0), a.brokerLogin(t, 1), b.brokerLogin(t, 0)
	if _, ok := a.c.Current(foreign, a.policy); ok {
		t.Fatal("foreign session")
	}
	for _, edit := range []func(map[string]any){
		func(m map[string]any) { delete(m, providerClaim) },
		func(m map[string]any) { delete(m, upstreamClaim) },
		func(m map[string]any) { delete(m, "auth_time") },
		func(m map[string]any) { m["auth_time"] = a.now.Unix() + 1 },
		func(m map[string]any) { m["auth_time"] = "now" },
		func(m map[string]any) { m["auth_time"] = nil },
		func(m map[string]any) { m["auth_time"] = a.now.Unix(); m["iat"] = a.now.Unix() - 1 },
		func(m map[string]any) { m["sub"] = a.cfg.Users[1].Subject },
		func(m map[string]any) { m["iss"] = b.cfg.Issuer },
		func(m map[string]any) { m["aud"] = "another-workspace" },
		func(m map[string]any) { m["tid"] = "another-tenant" },
		func(m map[string]any) { m["nonce"] = "another-nonce" },
		func(m map[string]any) { m[providerClaim] = a.cfg.Broker[1].ProviderID },
		func(m map[string]any) { m[providerClaim] = "provider-a" },
		func(m map[string]any) { m[upstreamClaim] = "shared@example.invalid" },
		func(m map[string]any) { m[upstreamClaim] = []string{"employee-42"} },
		func(m map[string]any) { m[strings.ToUpper(providerClaim)] = m[providerClaim] },
		func(m map[string]any) { m[strings.ToUpper(upstreamClaim)] = m[upstreamClaim]; delete(m, upstreamClaim) },
	} {
		a.brokerDeny(t, a.brokerFlow(t, 0, edit))
	}

	// A second test issuer cannot sign a token on behalf of the first.
	a.provider.mu.Lock()
	original := a.provider.signer
	a.provider.signer = b.provider.signer
	a.provider.mu.Unlock()
	a.brokerDeny(t, a.brokerFlow(t, 0, nil))
	a.provider.mu.Lock()
	a.provider.signer = original
	a.provider.mu.Unlock()
	if len(a.c.sessions) != 2 {
		t.Fatal("unexpected session publication")
	}
	for _, digest := range []string{one, two} {
		if _, ok := a.c.Current(digest, a.policy); !ok {
			t.Fatal("bad login invalidated another account")
		}
	}
	// A direct profile may not silently consume an upstream assertion.
	direct := setup(t)
	for _, key := range []string{providerClaim, upstreamClaim, strings.ToUpper(providerClaim)} {
		start, _ := direct.callback(t, func(m map[string]any) { m[key] = "upstream" }, nil)
		direct.brokerDeny(t, start)
	}
	raw, err := json.Marshal(direct.c.Version())
	if err != nil || strings.Contains(string(raw), "broker") {
		t.Fatal("changed direct bookmark")
	}
}

func TestBrokerWithdrawalDuringExchange(t *testing.T) {
	s := setupBroker(t)
	one, two := s.brokerLogin(t, 0), s.brokerLogin(t, 1)
	start := s.brokerFlow(t, 0, nil)
	s.dir.Generation++
	s.dir.AsOf = s.now
	s.dir.Broker.Bindings[0].LogoutThrough = s.now.Unix()
	next, err := json.Marshal(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	s.provider.mu.Lock()
	s.provider.gate = func() {
		if err := os.WriteFile(s.c.source, next, 0600); err != nil {
			t.Error(err)
		}
	}
	s.provider.mu.Unlock()
	s.brokerDeny(t, start)
	if _, ok := s.c.Current(one, s.policy); ok || len(s.c.sessions) != 1 || s.c.Version().Generation != s.dir.Generation {
		t.Fatal("withdrawal was not applied before local session publication")
	}
	if _, ok := s.c.Current(two, s.policy); !ok {
		t.Fatal("another account was retired by an in-flight logout")
	}
}

func TestBrokerLogoutRetiresPriorAuthenticationOnly(t *testing.T) {
	s := setupBroker(t)
	old1, old2, sibling := s.brokerLogin(t, 0), s.brokerLogin(t, 0), s.brokerLogin(t, 1)
	pending := s.brokerFlow(t, 0, nil)
	cutoff := s.now.Unix()
	s.now = s.now.Add(5 * time.Second)
	fresh := s.brokerLogin(t, 0)
	before, err := s.c.Eligible(s.policy)
	if err != nil || len(before) != 2 {
		t.Fatal("missing assignments")
	}
	s.dir.AsOf = s.now
	s.dir.Broker.Bindings[0].LogoutThrough = cutoff
	s.publish(t, nil)
	if _, ok := s.c.Current(sibling, s.policy); !ok {
		t.Fatal("logout of another provider affected sibling")
	}
	for _, digest := range []string{old1, old2} {
		if _, ok := s.c.Current(digest, s.policy); ok {
			t.Fatal("old session survived")
		}
	}
	if _, ok := s.c.Current(fresh, s.policy); !ok {
		t.Fatal("delayed event revoked later authentication")
	}
	s.brokerDeny(t, pending)
	for _, at := range []int64{cutoff - 1, cutoff} {
		s.brokerDeny(t, s.brokerFlow(t, 0, func(m map[string]any) { m["auth_time"] = at }))
	}
	relogin := s.brokerLogin(t, 0)
	s.publish(t, nil)
	after, err := s.c.Eligible(s.policy)
	if err != nil || len(after) != 2 || after[0].Binding == before[0].Binding || after[1].Binding == before[1].Binding {
		t.Fatal("old handoffs reused after directory change")
	}
	if _, ok := s.c.Current(relogin, s.policy); !ok {
		t.Fatal("idempotent feed revoked new login")
	}
	s.c.Logout(fresh)
	if _, ok := s.c.Current(relogin, s.policy); !ok {
		t.Fatal("local logout changed another browser")
	}
	s.policy.Accounts[0].Revoked = true
	if _, ok := s.c.Current(relogin, s.policy); ok {
		t.Fatal("lost local grant still active")
	}
	s.brokerDeny(t, s.brokerFlow(t, 0, nil))
	s.policy.Accounts[0].Revoked = false
	s.publish(t, func(d *Directory) { d.Users.Resources[0].Active = false })
	s.brokerDeny(t, s.brokerFlow(t, 0, nil))
	if _, ok := s.c.Current(sibling, s.policy); !ok {
		t.Fatal("independent subject lost access")
	}
}
