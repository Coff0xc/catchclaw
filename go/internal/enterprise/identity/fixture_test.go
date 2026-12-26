package identity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const testHost = "127.0.0.1:23642"

type synthetic struct {
	cfg      Config
	dir      Directory
	policy   Policy
	path     string
	c        *Client
	now      time.Time
	roots    *x509.CertPool
	provider *provider
}

type codeResponse struct {
	challenge string
	body      []byte
	mime      string
	status    int
}

type provider struct {
	t      *testing.T
	calls  atomic.Int32
	gate   func()
	mu     sync.Mutex
	codes  map[string]codeResponse
	keys   jose.JSONWebKeySet
	signer jose.Signer
}

func (p *provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.calls.Add(1)
	p.mu.Lock()
	defer p.mu.Unlock()
	switch r.URL.Path {
	case "/keys":
		w.Header().Set("Content-Type", "application/jwk-set+json")
		if r.Method != "GET" || r.Header.Get("Authorization") != "" {
			p.t.Error("unexpected key lookup credentials")
		}
		if err := json.NewEncoder(w).Encode(p.keys); err != nil {
			p.t.Error(err)
		}
	case "/token":
		if p.gate != nil {
			p.gate()
		}
		if r.Method != "POST" || r.Header.Get("Authorization") != "" || r.ParseForm() != nil ||
			r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("redirect_uri") != "http://"+testHost+CallbackPath ||
			r.Form.Get("client_id") != "local-desktop" || len(r.Form) != 5 {
			p.t.Error("public client parameters")
			w.WriteHeader(400)
			return
		}
		code := r.Form.Get("code")
		res, ok := p.codes[code]
		delete(p.codes, code)
		if !ok || oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != res.challenge {
			p.t.Error("missing or invalid PKCE")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", res.mime)
		if res.status == 307 {
			w.Header().Set("Location", "/unexpected")
		}
		w.WriteHeader(res.status)
		_, _ = w.Write(res.body)
	default:
		p.t.Error("unconfigured route or redirect was requested")
		w.WriteHeader(404)
	}
}

func (p *provider) rotate(t *testing.T) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}}
	p.signer, err = jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
}

func writeJSON(t testing.TB, path string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	writeBytes(t, path, raw)
}

func writeBytes(t testing.TB, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func list[T any](items ...T) List[T] {
	return List[T]{Schemas: []string{ListSchema}, TotalResults: len(items), StartIndex: 1, ItemsPerPage: len(items), Resources: items}
}

func setup(t *testing.T) *synthetic {
	t.Helper()
	p := &provider{t: t, codes: map[string]codeResponse{}}
	p.rotate(t)
	server := httptest.NewTLSServer(p)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	scope := Scope{"test-acme", "eu", "demo"}
	now := time.Now().UTC().Truncate(time.Second)
	cfg := Config{
		Schema: ConfigSchema, Scope: scope, Issuer: server.URL, ClientID: "local-desktop", AuthorizationURL: server.URL + "/auth",
		TokenURL: server.URL + "/token", JWKSURL: server.URL + "/keys", TenantClaim: "tid", TenantValue: "europe", Directory: "directory.json",
		Users:  []Binding{{"stable-id-A", "u1", "april"}, {"stable-id-B", "u2", "ben"}},
		Groups: []RoleBinding{{"g1", "operator"}, {"g2", "viewer"}},
	}
	d := Directory{Schema: DirectorySchema, Scope: scope, Issuer: cfg.Issuer, TenantValue: cfg.TenantValue,
		Generation: 1, AsOf: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Complete: true,
		Users:  list(User{[]string{UserSchema}, "u1", true}, User{[]string{UserSchema}, "u2", true}),
		Groups: list(Group{[]string{GroupSchema}, "g1", []Member{{"u1", "User"}}}, Group{[]string{GroupSchema}, "g2", []Member{{"u2", "User"}}}),
	}
	policy := Policy{scope, []Account{{"april", "operator", "r1", now.Add(time.Hour), false}, {"ben", "viewer", "r1", now.Add(time.Hour), false}}}
	path := filepath.Join(t.TempDir(), "identity.json")
	writeJSON(t, path, cfg)
	writeJSON(t, cfg.source(path), d)
	c, err := OpenWithRoots(path, scope, roots)
	if err != nil {
		t.Fatal(err)
	}
	s := &synthetic{cfg, d, policy, path, c, now, roots, p}
	c.now = func() time.Time { return s.now }
	return s
}

func (s *synthetic) begin(t *testing.T) (Start, url.Values) {
	t.Helper()
	start, err := s.c.Begin(testHost)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(start.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if "https://"+u.Host+u.Path != s.cfg.AuthorizationURL || q.Get("redirect_uri") != "http://"+testHost+CallbackPath || q.Get("client_id") != s.cfg.ClientID ||
		q.Get("response_type") != "code" || q.Get("scope") != "openid" || q.Get("state") == "" || q.Get("nonce") == "" ||
		q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" || len(q) != 8 ||
		start.Proof == "" || start.Proof == q.Get("state") || start.Proof == q.Get("nonce") {
		t.Fatal("invalid login URL")
	}
	return start, q
}

func (s *synthetic) callback(t *testing.T, edit func(map[string]any), bad func(*codeResponse)) (Start, string) {
	t.Helper()
	start, q := s.begin(t)
	claims := map[string]any{"iss": s.cfg.Issuer, "aud": s.cfg.ClientID, "nonce": q.Get("nonce"), "sub": "stable-id-A", "tid": "europe", "iat": s.now.Unix(), "exp": s.now.Add(time.Hour).Unix()}
	if edit != nil {
		edit(claims)
	}
	p := s.provider
	p.mu.Lock()
	defer p.mu.Unlock()
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := p.signer.Sign(body)
	if err != nil {
		t.Fatal(err)
	}
	token, err := sig.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]string{"token_type": "Bearer", "access_token": "upstream-only", "id_token": token, "refresh_token": "never-retain"})
	if err != nil {
		t.Fatal(err)
	}
	res := codeResponse{q.Get("code_challenge"), data, "application/json", 200}
	if bad != nil {
		bad(&res)
	}
	code := rand.Text()
	p.codes[code] = res
	query := url.Values{"state": {q.Get("state")}, "iss": {s.cfg.Issuer}, "code": {code}}.Encode()
	if err := s.c.Callback(testHost, query); err != nil {
		t.Fatal(err)
	}
	return start, query
}

func (s *synthetic) login(t *testing.T, subject string) (Session, string) {
	t.Helper()
	start, _ := s.callback(t, func(m map[string]any) { m["sub"] = subject }, nil)
	session, err := s.c.Finish(context.Background(), testHost, start.Proof, s.policy)
	if err != nil {
		t.Fatal(err)
	}
	return session, evidence.HashBytes([]byte(session.Token))
}
