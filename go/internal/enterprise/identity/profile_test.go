package identity

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestRejectUnapprovedSigningProfileBeforeKeyLookup(t *testing.T) {
	s := setup(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []struct {
		algorithm jose.SignatureAlgorithm
		header    *jose.SignerOptions
	}{
		{jose.PS256, (&jose.SignerOptions{}).WithHeader("kid", "k1")},
		{jose.RS256, &jose.SignerOptions{}},
		{jose.RS256, (&jose.SignerOptions{}).WithHeader("kid", "k1").WithHeader("jku", "https://other.invalid")},
		{jose.RS256, (&jose.SignerOptions{}).WithHeader("kid", "k1").WithHeader("x5u", "https://other.invalid")},
	} {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: profile.algorithm, Key: key}, profile.header)
		if err != nil {
			t.Fatal(err)
		}
		s.provider.mu.Lock()
		s.provider.signer = signer
		s.provider.mu.Unlock()
		start, _ := s.callback(t, nil, nil)
		before := s.provider.calls.Load()
		if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); !errors.Is(err, ErrDenied) || s.provider.calls.Load() != before+1 {
			t.Fatal("invalid signing profile reached key endpoint")
		}
	}
}

func TestUnchangedFileStillChecksBytesAndTime(t *testing.T) {
	s := setup(t)
	config, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeBytes(t, s.path, config)
	if _, err := s.c.Eligible(s.policy); err != nil {
		t.Fatal("configuration whitespace", err)
	}
	prev, err := os.Stat(s.c.source)
	if err != nil {
		t.Fatal(err)
	}
	s.publish(t, func(d *Directory) {
		d.Groups.Resources[0].Members[0].Value = "u2"
		d.Groups.Resources[1].Members[0].Value = "u1"
	})
	if err = os.Chtimes(s.c.source, prev.ModTime(), prev.ModTime()); err != nil {
		t.Fatal(err)
	}
	current, err := os.Stat(s.c.source)
	if err != nil || prev.Size() != current.Size() {
		t.Fatal("measurement fixture changed size")
	}
	if recipients, err := s.c.Eligible(s.policy); err != nil || len(recipients) > 0 {
		t.Fatal("reused previous directory")
	}
	s.now = s.dir.ExpiresAt
	if _, err := s.c.Eligible(s.policy); !errors.Is(err, ErrDirectory) {
		t.Fatal("accepted expired unchanged bytes")
	}
}

func TestSigningKeyProfile(t *testing.T) {
	s := setup(t)
	raw, err := json.Marshal(s.provider.keys.Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range [][]json.RawMessage{nil, {raw, raw}, {[]byte("[]")}} {
		if _, err = signingKey(set, "k1"); !errors.Is(err, ErrDenied) {
			t.Fatal("accepted malformed or ambiguous key set")
		}
	}
	if _, err = signingKey([]json.RawMessage{raw}, "other"); !errors.Is(err, ErrDenied) {
		t.Fatal("unknown signing key")
	}
	for _, tc := range []struct {
		field string
		value any
		valid bool
	}{
		{"key_ops", []string{"verify"}, true},
		{"key_ops", []string{"sign"}, false},
		{"key_ops", []string{"verify", "encrypt"}, false},
		{"key_ops", nil, false},
		{"use", "enc", false},
		{"use", "", false},
		{"alg", "RS512", false},
		{"alg", nil, false},
		{"d", "invalid", false},
		{"KID", "k1", false},
		{"x5u", "https://another.invalid", false},
	} {
		var shape map[string]any
		if err = json.Unmarshal(raw, &shape); err != nil {
			t.Fatal(err)
		}
		shape[tc.field] = tc.value
		altered, err := json.Marshal(shape)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = signingKey([]json.RawMessage{altered}, "k1"); (err == nil) != tc.valid {
			t.Fatal("unexpected validation", tc.field)
		}
	}
}

func TestOnlyTrustedTLS(t *testing.T) {
	s := setup(t)
	// The empty test trust store cannot validate the local TLS fixture.
	c, err := OpenWithRoots(s.path, s.cfg.Scope, x509.NewCertPool())
	if err != nil {
		t.Fatal(err)
	}
	s.c = c
	start, _ := s.callback(t, nil, nil)
	if _, err = c.Finish(t.Context(), testHost, start.Proof, s.policy); !errors.Is(err, ErrDenied) || s.provider.calls.Load() != 0 {
		t.Fatal("untrusted TLS accepted")
	}
	cfg := s.cfg
	cfg.Issuer = "https://idp.example.invalid"
	cfg.AuthorizationURL, cfg.TokenURL, cfg.JWKSURL = cfg.Issuer+"/auth", cfg.Issuer+"/token", cfg.Issuer+"/keys"
	d := s.dir
	d.Issuer = cfg.Issuer
	writeJSON(t, s.path, cfg)
	writeJSON(t, s.c.source, d)
	if _, err := OpenWithRoots(s.path, cfg.Scope, s.roots); !errors.Is(err, ErrConfig) {
		t.Fatal("custom test trust escaped loopback")
	}
	if _, err := Open(s.path, cfg.Scope); err != nil {
		t.Fatal("ordinary provider configuration", err)
	}
}

func TestNoGrantFromProviderRolesOrDisplayNames(t *testing.T) {
	s := setup(t)
	for _, bad := range []func(map[string]any){
		func(m map[string]any) { m["sub"] = "u1" },
		func(m map[string]any) { m["sub"] = "april@corp.example" },
		func(m map[string]any) { m["sub"] = "STABLE-ID-A" },
		func(m map[string]any) { m["iat"] = s.now.Add(time.Second).Unix() },
		func(m map[string]any) { m["exp"] = float64(s.now.Add(time.Minute).Unix()) + 0.5 },
		func(m map[string]any) { m["nbf"] = "0" },
		func(m map[string]any) { m["at_hash"] = nil },
		func(m map[string]any) { m["aud"] = "wrong" },
		func(m map[string]any) { m["tid"] = []string{s.cfg.TenantValue} },
		func(m map[string]any) {
			m["groups"] = []string{"g1"}
			m["preferred_username"] = "april"
			m["sub"] = "external"
		},
	} {
		start, _ := s.callback(t, bad, nil)
		if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); !errors.Is(err, ErrDenied) {
			t.Fatal("unbound ID token accepted")
		}
	}
	start, _ := s.callback(t, func(m map[string]any) {
		m["sub"] = "stable-id-B"
		m["roles"] = []string{"admin"}
		m["groups"] = []string{"g1"}
		m["name"] = "april"
	}, nil)
	session, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy)
	if err != nil || session.Grant.Name != "ben" || session.Grant.Role != "viewer" {
		t.Fatal("provider profile changed local permissions")
	}
}

func TestResponseAndFlowBoundaries(t *testing.T) {
	s := setup(t)
	start, q := s.begin(t)
	if strings.Contains(start.AuthorizationURL, start.Proof) {
		t.Fatal("proof included in URL")
	}
	makeQuery := func(state string) string {
		return url.Values{"state": {state}, "code": {"x"}, "iss": {s.cfg.Issuer}}.Encode()
	}
	if s.c.Callback(testHost, makeQuery(q.Get("state"))+"&state=extra") == nil ||
		s.c.Callback(testHost, strings.Repeat("x", 8193)) == nil ||
		s.c.Callback(testHost, makeQuery(q.Get("state"))+"&session_state=unrecognized") == nil {
		t.Fatal("unexpected response parameters")
	}
	if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); err == nil {
		t.Fatal("redeemed unaccepted response")
	}
	for _, bad := range []func(*codeResponse){
		func(r *codeResponse) {
			r.body = bytes.Replace(r.body, []byte(`"id_token":`), []byte(`"id_token":"malformed","ignored":`), 1)
		},
		func(r *codeResponse) {
			r.body = bytes.Replace(r.body, []byte(`"id_token":`), []byte(`"id_token":42,"ignored":`), 1)
		},
		func(r *codeResponse) {
			r.body = bytes.Replace(r.body, []byte(`"upstream-only"`), []byte(`"invalid token"`), 1)
		},
	} {
		start, _ = s.callback(t, nil, bad)
		if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); !errors.Is(err, ErrDenied) {
			t.Fatal("malformed token")
		}
	}
}
