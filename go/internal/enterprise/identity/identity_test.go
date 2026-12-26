package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestLoginAndEndSession(t *testing.T) {
	s := setup(t)
	c := s.c
	before, err := c.Eligible(s.policy)
	if err != nil || len(before) != 2 || before[0].Name != "april" || before[0].Role != "operator" || before[1].Role != "viewer" ||
		s.provider.calls.Load() != 0 {
		t.Fatalf("eligible %v %v", before, err)
	}
	start, q := s.callback(t, nil, nil)
	if c.Callback(testHost, q) == nil {
		t.Fatal("accepted repeated callback")
	}
	if _, err = c.Finish(t.Context(), testHost, "unrelated", s.policy); !errors.Is(err, ErrFlow) || s.provider.calls.Load() != 0 {
		t.Fatal("exchanged without proof")
	}
	sess, err := c.Finish(t.Context(), testHost, start.Proof, s.policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Finish(t.Context(), testHost, start.Proof, s.policy); !errors.Is(err, ErrFlow) || s.provider.calls.Load() != 2 {
		t.Fatal("exchanged twice")
	}
	raw, err := json.Marshal(sess)
	if err != nil || string(raw) != `{"token":"`+sess.Token+`"}` || !strings.HasPrefix(sess.Token, "ccid_") || strings.Contains(string(raw), "upstream-only") {
		t.Fatal("must only return a fresh session token")
	}
	digest := evidence.HashBytes([]byte(sess.Token))
	g, ok := c.Current(digest, s.policy)
	if !ok || g != sess.Grant || g.Name != "april" || g.Revision != before[0].Revision || !g.Expires.Equal(s.now.Add(sessionTTL)) {
		t.Fatal("wrong grant")
	}
	if _, ok = c.Current(sess.Token, s.policy); ok {
		t.Fatal("raw token instead of digest")
	}
	c.Logout(digest)
	if _, ok = c.Current(digest, s.policy); ok {
		t.Fatal("logged-out session is valid")
	}
	s.provider.rotate(t)
	_, digest = s.login(t, "stable-id-B")
	s.now = s.now.Add(sessionTTL)
	if _, ok = c.Current(digest, s.policy); ok {
		t.Fatal("expired session is valid")
	}
}

func TestBoundFlows(t *testing.T) {
	s := setup(t)
	c := s.c
	for _, h := range []string{"localhost:9000", "[::1]:8080", "127.0.0.1:0", "127.0.0.1:08080", "127.0.0.1:80000", "192.0.2.1:8000"} {
		if _, err := c.Begin(h); err == nil {
			t.Fatal("unexpected callback host", h)
		}
	}
	start, q := s.begin(t)
	if _, err := c.Begin("127.0.0.1:9090"); err == nil {
		t.Fatal("changed origin")
	}
	callback := url.Values{"state": {q.Get("state")}, "iss": {s.cfg.Issuer}, "code": {"x"}}
	if c.Callback("127.0.0.1:9090", callback.Encode()) == nil || c.Callback(testHost, "state=missing") == nil || c.Callback(testHost, "state=%zz") == nil {
		t.Fatal("invalid callback")
	}
	if c.Callback(testHost, callback.Encode()+"&code=other") == nil || c.Callback(testHost, callback.Encode()) == nil {
		t.Fatal("duplicate code reuse")
	}
	if _, err := c.Finish(t.Context(), testHost, start.Proof, s.policy); err == nil {
		t.Fatal("misused response")
	}
	for _, bad := range []string{"", "https://else.invalid"} {
		_, q = s.begin(t)
		callback.Set("state", q.Get("state"))
		callback.Set("iss", bad)
		if c.Callback(testHost, callback.Encode()) == nil {
			t.Fatal("accepted unbound issuer")
		}
	}
	start, _ = s.callback(t, nil, nil)
	s.now = s.now.Add(codeTTL)
	if _, err := c.Finish(t.Context(), testHost, start.Proof, s.policy); err == nil {
		t.Fatal("late proof")
	}
	start, _ = s.callback(t, nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Finish(ctx, testHost, start.Proof, s.policy); err == nil {
		t.Fatal("canceled")
	}
	if _, err := c.Finish(t.Context(), "127.0.0.1:9090", start.Proof, s.policy); err == nil {
		t.Fatal("wrong host")
	}
	if s.provider.calls.Load() != 0 {
		t.Fatal("bad flow reached provider")
	}
	for range maxFlows {
		s.begin(t)
	}
	if _, err := c.Begin(testHost); err == nil {
		t.Fatal("pending capacity")
	}
	s.now = s.now.Add(flowTTL)
	s.begin(t)
}

func TestOneConcurrentExchange(t *testing.T) {
	s := setup(t)
	start, _ := s.callback(t, nil, nil)
	var wg sync.WaitGroup
	var ok atomic.Int32
	for range 8 {
		wg.Go(func() {
			if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); err == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 || s.provider.calls.Load() != 2 {
		t.Fatal("multiple exchanges")
	}
}

func TestProviderClaims(t *testing.T) {
	s := setup(t)
	cases := map[string]any{
		"iss": "https://else.invalid", "aud": []string{"local-desktop", "second"}, "sub": "april", "nonce": "another",
		"exp": s.now.Unix(), "iat": s.now.Add(-301 * time.Second).Unix(), "nbf": s.now.Add(time.Second).Unix(),
		"tid": "other", "azp": "another", "at_hash": "wrong", "SUB": "stable-id-A", "AZP": "wrong",
	}
	for key, v := range cases {
		t.Run(key, func(t *testing.T) {
			start, _ := s.callback(t, func(m map[string]any) { m[key] = v }, nil)
			if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); !errors.Is(err, ErrDenied) {
				t.Fatalf("wrong %s accepted, error %v", key, err)
			}
		})
	}
	for _, k := range []string{"iss", "sub", "tid", "aud", "iat", "nonce", "exp"} {
		start, _ := s.callback(t, func(m map[string]any) { delete(m, k); m["email"] = "april@example.test" }, nil)
		if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); !errors.Is(err, ErrDenied) {
			t.Fatal("missing", k)
		}
	}
	start, _ := s.callback(t, nil, nil)
	s.provider.rotate(t)
	if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); !errors.Is(err, ErrDenied) {
		t.Fatal("obsolete signing key")
	}
}

func TestRejectBadProviderResponse(t *testing.T) {
	s := setup(t)
	for _, bad := range []func(*codeResponse){
		func(r *codeResponse) { r.status = 307 },
		func(r *codeResponse) { r.mime = "text/html" },
		func(r *codeResponse) { r.body = bytes.Repeat([]byte("x"), 129<<10) },
		func(r *codeResponse) { r.body = []byte(`{"error":"provider private details"}`) },
		func(r *codeResponse) {
			r.body = bytes.Replace(r.body, []byte("{"), []byte(`{"access_token":"again",`), 1)
		},
		func(r *codeResponse) { r.body = bytes.Replace(r.body, []byte("{"), []byte(`{"ID_TOKEN":"again",`), 1) },
		func(r *codeResponse) { r.body = bytes.Replace(r.body, []byte("Bearer"), []byte("Basic"), 1) },
	} {
		start, _ := s.callback(t, nil, bad)
		if _, err := s.c.Finish(t.Context(), testHost, start.Proof, s.policy); err != ErrDenied {
			t.Fatalf("invalid response %v", err)
		}
	}
}
