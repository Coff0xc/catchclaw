package identity

import (
	"errors"
	"testing"
	"time"
)

func TestSessionRevocationOnMembershipChange(t *testing.T) {
	s := setup(t)
	_, ben := s.login(t, "stable-id-B")
	for name, mutate := range map[string]func(*Directory){
		"disabled":               func(d *Directory) { d.Users.Resources[0].Active = false },
		"lost direct group":      func(d *Directory) { d.Groups.Resources[0].Members = []Member{} },
		"group no longer mapped": func(d *Directory) { d.Groups.Resources[0].ID = "unmapped" },
		"several mapped groups": func(d *Directory) {
			d.Groups.Resources[1].Members = append(d.Groups.Resources[1].Members, Member{"u1", "User"})
		},
		"user deleted": func(d *Directory) {
			d.Users = list(d.Users.Resources[1])
			d.Groups.Resources[0].Members = []Member{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, april := s.login(t, "stable-id-A")
			s.publish(t, mutate)
			// Somebody else's request sees the change before the former operator.
			current, recipients, ok := s.c.Authorize(ben, s.policy)
			if !ok || current.Name != "ben" || len(recipients) != 1 || recipients[0].Name != "ben" {
				t.Fatal("non-atomic recipient and operator check")
			}
			start, _ := s.callback(t, nil, nil)
			if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); !errors.Is(err, ErrDenied) {
				t.Fatal("inactive principal accepted")
			}
			s.publish(t, nil)
			if active, err := s.c.Eligible(s.policy); err != nil || len(active) != 2 {
				t.Fatal("restored membership not reflected")
			}
			if _, ok := s.c.Current(april, s.policy); ok {
				t.Fatal("reactivated historical token")
			}
		})
	}
}

func TestDirectRoleAndLocalPolicy(t *testing.T) {
	s := setup(t)
	_, digest := s.login(t, "stable-id-A")
	s.publish(t, func(d *Directory) {
		d.Groups.Resources[0].Members = []Member{}
		d.Groups.Resources[1].Members = append(d.Groups.Resources[1].Members, Member{"u1", "User"})
	})
	active, err := s.c.Eligible(s.policy)
	if err != nil || len(active) != 1 || active[0].Name != "ben" {
		t.Fatal("different roles must not be unioned")
	}
	s.policy.Accounts[0].Role = "viewer"
	if _, ok := s.c.Current(digest, s.policy); ok {
		t.Fatal("group downgrade retained old token")
	}
	session, _ := s.login(t, "stable-id-A")
	if session.Grant.Role != "viewer" {
		t.Fatal("incorrect downgraded role")
	}
}

func TestLocalPolicyRevocation(t *testing.T) {
	s := setup(t)
	for name, change := range map[string]func(*Policy){
		"revoked":            func(p *Policy) { p.Accounts[0].Revoked = true },
		"expired":            func(p *Policy) { p.Accounts[0].Expires = s.now },
		"missing":            func(p *Policy) { p.Accounts = p.Accounts[1:] },
		"role changed":       func(p *Policy) { p.Accounts[0].Role = "admin" },
		"credential rotated": func(p *Policy) { p.Accounts[0].Revision = "rotated" },
		"expiry extended":    func(p *Policy) { p.Accounts[0].Expires = p.Accounts[0].Expires.Add(time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			_, digest := s.login(t, "stable-id-A")
			p := clone(t, s.policy)
			change(&p)
			if _, err := s.c.Eligible(p); err != nil {
				t.Fatal(err)
			}
			if _, ok := s.c.Current(digest, s.policy); ok {
				t.Fatal("prior session revived after policy reset")
			}
		})
	}
	_, digest := s.login(t, "stable-id-A")
	for _, change := range []func(*Policy){
		func(p *Policy) { p.Scope.Environment = "other" },
		func(p *Policy) { p.Scope.TenantID = "other" },
		func(p *Policy) { p.Scope.Region = "other" },
		func(p *Policy) { p.Accounts[0].Name = "" },
		func(p *Policy) { p.Accounts[0].Revision = "" },
		func(p *Policy) { p.Accounts[0].Role = "unknown" },
		func(p *Policy) { p.Accounts[0].Expires = time.Time{} },
		func(p *Policy) { p.Accounts = append(p.Accounts, p.Accounts[0]) },
	} {
		p := clone(t, s.policy)
		change(&p)
		if _, grants, ok := s.c.Authorize(digest, p); ok || grants != nil {
			t.Fatal("invalid scope or local identity")
		}
	}
	if _, grants, ok := s.c.Authorize("arbitrary", s.policy); ok || grants != nil {
		t.Fatal("anonymous list disclosure")
	}
}

func TestSessionLifetime(t *testing.T) {
	s := setup(t)
	s.policy.Accounts[0].Expires = s.now.Add(5 * time.Minute)
	session, _ := s.login(t, "stable-id-A")
	if !session.Grant.Expires.Equal(s.policy.Accounts[0].Expires) {
		t.Fatal("exceeded local grant")
	}
	s.publish(t, func(d *Directory) { d.ExpiresAt = s.now.Add(3 * time.Minute) })
	session, _ = s.login(t, "stable-id-A")
	if !session.Grant.Expires.Equal(s.now.Add(3 * time.Minute)) {
		t.Fatal("exceeded directory expiry")
	}
	start, _ := s.callback(t, func(claims map[string]any) {
		claims["exp"] = s.now.Add(time.Minute).Unix()
		claims["aud"] = []string{s.cfg.ClientID}
		claims["azp"] = s.cfg.ClientID
		claims["nbf"] = s.now.Unix()
	}, nil)
	session, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy)
	if err != nil || !session.Grant.Expires.Equal(s.now.Add(time.Minute)) {
		t.Fatal("exceeded ID token expiry", err)
	}
}

func TestSnapshotChangedBeforeAndDuringExchange(t *testing.T) {
	s := setup(t)
	start, _ := s.callback(t, nil, nil)
	s.publish(t, nil)
	if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); !errors.Is(err, ErrDenied) || s.provider.calls.Load() != 0 {
		t.Fatal("redeemed code against a changed snapshot")
	}
	start, _ = s.callback(t, nil, nil)
	arrived := make(chan struct{})
	release := make(chan struct{})
	s.provider.mu.Lock()
	s.provider.gate = func() {
		close(arrived)
		<-release
	}
	s.provider.mu.Unlock()
	finished := make(chan error, 1)
	go func() {
		_, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy)
		finished <- err
	}()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("exchange never began")
	}
	func() {
		defer close(release)
		s.publish(t, func(d *Directory) { d.Users.Resources[0].Active = false })
		if allowed, err := s.c.Eligible(s.policy); err != nil || len(allowed) != 1 {
			t.Fatal("local directory unavailable during token lookup")
		}
		s.publish(t, nil)
	}()
	if err := <-finished; !errors.Is(err, ErrDenied) || len(s.c.sessions) != 0 {
		t.Fatalf("session issued after in-flight authorization changed: %v", err)
	}
}
