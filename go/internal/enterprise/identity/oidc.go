package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func (c Config) oauth(host string) oauth2.Config {
	return oauth2.Config{
		ClientID: c.ClientID, RedirectURL: "http://" + host + CallbackPath,
		Scopes:   []string{oidc.ScopeOpenID},
		Endpoint: oauth2.Endpoint{AuthURL: c.AuthorizationURL, TokenURL: c.TokenURL, AuthStyle: oauth2.AuthStyleInParams},
	}
}

// Both requests are pinned to explicit same-origin HTTPS endpoints. Reject
// redirects, oversized responses, aliases and duplicate keys at the boundary.
// Provider errors, bodies and URL parameters never cross the package API.
type providerTransport struct {
	base        *http.Transport
	token, keys string
}

func (t providerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	keyRequest := req.Method == http.MethodGet && req.URL.String() == t.keys
	if !keyRequest && (req.Method != http.MethodPost || req.URL.String() != t.token) {
		return nil, ErrDenied
	}
	res, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, ErrDenied
	}
	defer res.Body.Close()
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || res.StatusCode != http.StatusOK || len(res.Header.Values("Content-Type")) != 1 ||
		(media != "application/json" && (!keyRequest || media != "application/jwk-set+json")) {
		return nil, ErrDenied
	}
	const limit = 128 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) > limit || !utf8.Valid(raw) || !json.Valid(raw) ||
		bytes.Count(raw, []byte("{")) > 256 || bytes.Count(raw, []byte("[")) > 256 {
		return nil, ErrDenied
	}
	if _, err = evidence.HashJSON(raw); err != nil {
		return nil, ErrDenied
	}
	if !keyRequest {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields["id_token"] == nil || fields["access_token"] == nil ||
			fields["token_type"] == nil || fields["error"] != nil {
			return nil, ErrDenied
		}
		for name := range fields {
			if !printable(name, 256) {
				return nil, ErrDenied
			}
			switch strings.ToLower(name) {
			case "id_token", "access_token", "token_type", "error":
				if name != strings.ToLower(name) {
					return nil, ErrDenied
				}
			}
		}
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	res.ContentLength = int64(len(raw))
	return res, nil
}

// Select a single declared public signing key for this login. No key URL
// is taken from a token. A fresh lookup prevents stale cached trust from
// authenticating new sessions while the fixed key endpoint is unavailable.
func (c *Client) keySet(ctx context.Context, client *http.Client, raw string) (*oidc.StaticKeySet, error) {
	if !printable(raw, 32<<10) {
		return nil, ErrDenied
	}
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(jws.Signatures) != 1 {
		return nil, ErrDenied
	}
	header := jws.Signatures[0].Protected
	if !opaque(header.KeyID) || header.JSONWebKey != nil {
		return nil, ErrDenied
	}
	for _, field := range []jose.HeaderKey{"jku", "x5u"} {
		if _, present := header.ExtraHeaders[field]; present {
			return nil, ErrDenied
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.config.JWKSURL, nil)
	if err != nil {
		return nil, ErrDenied
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, ErrDenied
	}
	defer res.Body.Close()
	var body map[string]json.RawMessage
	var keys []json.RawMessage
	if json.NewDecoder(res.Body).Decode(&body) != nil || len(body) != 1 ||
		json.Unmarshal(body["keys"], &keys) != nil || len(keys) > 64 {
		return nil, ErrDenied
	}
	return signingKey(keys, header.KeyID)
}

// Decode only the selected public key with go-jose. In particular, key_ops
// cannot authorize some other use in place of signature verification.
func signingKey(keys []json.RawMessage, kid string) (*oidc.StaticKeySet, error) {
	var match json.RawMessage
	for _, raw := range keys {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return nil, ErrDenied
		}
		for name := range fields {
			if !printable(name, 256) || name != "x5t#S256" && name != strings.ToLower(name) {
				return nil, ErrDenied
			}
		}
		if !claimString(fields["kid"], kid) {
			continue
		}
		if match != nil || fields["d"] != nil || fields["k"] != nil || fields["x5u"] != nil {
			return nil, ErrDenied
		}
		if alg, ok := fields["alg"]; ok && !claimString(alg, string(jose.RS256)) {
			return nil, ErrDenied
		}
		if use, ok := fields["use"]; ok && !claimString(use, "sig") {
			return nil, ErrDenied
		}
		if rawOps, ok := fields["key_ops"]; ok {
			var ops []string
			if json.Unmarshal(rawOps, &ops) != nil || len(ops) != 1 || ops[0] != "verify" {
				return nil, ErrDenied
			}
		}
		match = raw
	}
	var k jose.JSONWebKey
	if json.Unmarshal(match, &k) != nil {
		return nil, ErrDenied
	}
	pub, ok := k.Key.(*rsa.PublicKey)
	if !ok || !k.Valid() || !k.IsPublic() || pub.N.BitLen() < 2048 || pub.N.BitLen() > 8192 {
		return nil, ErrDenied
	}
	return &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{pub}}, nil
}

func claimString(raw json.RawMessage, expected string) bool {
	var v string
	return json.Unmarshal(raw, &v) == nil && v != "" && v == expected
}

func dateClaim(raw json.RawMessage) (time.Time, bool) {
	var n int64
	if json.Unmarshal(raw, &n) != nil || n <= 0 || n > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(n, 0).UTC(), true
}

// go-oidc verifies the signed ID token. Enforce this narrower local profile
// in addition to the library's checks, including exact claim spelling.
func (c *Client) claims(token *oidc.IDToken, nonce string, now time.Time) (verifiedLogin, bool) {
	var raw json.RawMessage
	if token.Claims(&raw) != nil || !utf8.Valid(raw) || !json.Valid(raw) ||
		bytes.Count(raw, []byte("{")) > 256 || bytes.Count(raw, []byte("[")) > 256 {
		return verifiedLogin{}, false
	}
	if _, err := evidence.HashJSON(raw); err != nil {
		return verifiedLogin{}, false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return verifiedLogin{}, false
	}
	cfg := c.config
	if !opaque(token.Subject) || token.Issuer != cfg.Issuer || len(token.Audience) != 1 ||
		token.Audience[0] != cfg.ClientID || token.Nonce != nonce ||
		!claimString(m["iss"], cfg.Issuer) || !claimString(m["sub"], token.Subject) ||
		!claimString(m[cfg.TenantClaim], cfg.TenantValue) || !claimString(m["nonce"], nonce) {
		return verifiedLogin{}, false
	}
	names := map[string]bool{}
	for key := range m {
		name := strings.ToLower(key)
		if names[name] || !printable(key, 256) {
			return verifiedLogin{}, false
		}
		switch name {
		case providerClaim, upstreamClaim:
			if cfg.Schema != BrokerConfigSchema || key != name {
				return verifiedLogin{}, false
			}
		case "iss", "sub", "aud", "iat", "exp", "nbf", "nonce", "azp", "at_hash":
			if key != name {
				return verifiedLogin{}, false
			}
		}
		names[name] = true
	}
	if !claimString(m["aud"], cfg.ClientID) {
		var audiences []string
		if json.Unmarshal(m["aud"], &audiences) != nil || len(audiences) != 1 || audiences[0] != cfg.ClientID {
			return verifiedLogin{}, false
		}
	}
	if azp, ok := m["azp"]; ok && !claimString(azp, cfg.ClientID) {
		return verifiedLogin{}, false
	}
	if hash, ok := m["at_hash"]; ok && !claimString(hash, token.AccessTokenHash) {
		return verifiedLogin{}, false
	}
	if v, ok := m["nbf"]; ok {
		before, valid := dateClaim(v)
		if !valid || before.After(now) {
			return verifiedLogin{}, false
		}
	}
	issued, ok := dateClaim(m["iat"])
	expires, valid := dateClaim(m["exp"])
	if !ok || !valid || !issued.Equal(token.IssuedAt) || !expires.Equal(token.Expiry) ||
		issued.After(now) || now.Sub(issued) > 5*time.Minute || !now.Before(expires) {
		return verifiedLogin{}, false
	}
	authenticated, accepted := cfg.authenticationTime(token.Subject, issued, m)
	if !accepted {
		return verifiedLogin{}, false
	}
	return verifiedLogin{subject: token.Subject, expires: expires, authenticatedAt: authenticated}, true
}

type verifiedLogin struct {
	subject         string
	expires         time.Time
	authenticatedAt int64
}

func (c *Client) exchange(ctx context.Context, f login) (verifiedLogin, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	base := &http.Transport{
		TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.roots},
		DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
	}
	defer base.CloseIdleConnections()
	client := &http.Client{
		Timeout: 8 * time.Second, Transport: providerTransport{base: base, token: c.config.TokenURL, keys: c.config.JWKSURL},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return ErrDenied },
	}
	ctx = oidc.ClientContext(ctx, client)
	cfg := c.config.oauth(f.host)
	token, err := cfg.Exchange(ctx, f.code, oauth2.VerifierOption(f.verifier))
	if err != nil || !strings.EqualFold(token.TokenType, "Bearer") || !printable(token.AccessToken, 32<<10) {
		return verifiedLogin{}, ErrDenied
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return verifiedLogin{}, ErrDenied
	}
	keys, err := c.keySet(ctx, client, raw)
	if err != nil {
		return verifiedLogin{}, ErrDenied
	}
	verifier := oidc.NewVerifier(c.config.Issuer, keys, &oidc.Config{
		ClientID: c.config.ClientID, SupportedSigningAlgs: []string{string(jose.RS256)}, Now: c.now,
	})
	id, err := verifier.Verify(ctx, raw)
	if err != nil || id.AccessTokenHash != "" && id.VerifyAccessToken(token.AccessToken) != nil {
		return verifiedLogin{}, ErrDenied
	}
	verified, ok := c.claims(id, f.nonce, c.now())
	if !ok {
		return verifiedLogin{}, ErrDenied
	}
	return verified, nil
}
