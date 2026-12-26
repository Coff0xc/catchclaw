package workbench

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
)

// All keys, credentials and directory rows belong to this temporary fixture.
// This is the complete HTTP session boundary, including the exchange over
// a separate TLS listener. It never contacts the internet.
type identityFixture struct {
	recoveryFixture
	cfg      identity.Config
	dir      identity.Directory
	s        *session
	roots    *x509.CertPool
	provider *workspaceIssuer
}

type workspaceIssuer struct {
	mu                    sync.Mutex
	issuer, host, subject string
	signer                jose.Signer
	keys                  jose.JSONWebKeySet
	codes                 map[string]url.Values
	beforeToken           func()
	exchanges             int
}

func (p *workspaceIssuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		w.WriteHeader(400)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /authorize":
		q := r.URL.Query()
		if q.Get("redirect_uri") != "http://"+p.host+identity.CallbackPath ||
			q.Get("client_id") != "workspace" || q.Get("nonce") == "" || q.Get("state") == "" ||
			q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
			q.Get("scope") != "openid" || q.Get("response_type") != "code" || len(q) != 8 {
			w.WriteHeader(400)
			return
		}
		code := rand.Text()
		p.codes[code] = q
		target := url.Values{"state": {q.Get("state")}, "iss": {p.issuer}, "code": {code}}
		w.Header().Set("Location", q.Get("redirect_uri")+"?"+target.Encode())
		w.WriteHeader(http.StatusFound)
	case "GET /keys":
		writeJSON(w, p.keys)
	case "POST /token":
		if r.ParseForm() != nil {
			w.WriteHeader(400)
			return
		}
		q := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		if q == nil || r.Form.Get("client_id") != q.Get("client_id") || r.Form.Get("redirect_uri") != q.Get("redirect_uri") ||
			r.Form.Get("grant_type") != "authorization_code" ||
			oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != q.Get("code_challenge") {
			w.WriteHeader(400)
			return
		}
		p.exchanges++
		if p.beforeToken != nil {
			p.beforeToken()
		}
		now := time.Now().UTC()
		claims, _ := json.Marshal(map[string]any{"iss": p.issuer, "sub": p.subject, "nonce": q.Get("nonce"), "aud": "workspace", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "tid": "acme-eu"})
		sig, err := p.signer.Sign(claims)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		token, err := sig.CompactSerialize()
		if err != nil {
			w.WriteHeader(500)
			return
		}
		writeJSON(w, map[string]string{"token_type": "Bearer", "access_token": "provider-token", "id_token": token, "refresh_token": "provider-refresh"})
	default:
		w.WriteHeader(404)
	}
}

func writeIdentity(t *testing.T, file string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func directoryList[T any](items []T) identity.List[T] {
	return identity.List[T]{Schemas: []string{identity.ListSchema}, TotalResults: len(items), StartIndex: 1, ItemsPerPage: len(items), Resources: items}
}

func newIdentityFixture(t *testing.T) *identityFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "workspace"))
	if err != nil {
		t.Fatal(err)
	}
	p := &workspaceIssuer{host: localHost, signer: signer, subject: "subject-operator", codes: map[string]url.Values{}, keys: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "workspace", Algorithm: "RS256", Use: "sig"}}}}
	ts := httptest.NewTLSServer(p)
	t.Cleanup(ts.Close)
	p.mu.Lock()
	p.issuer = ts.URL
	p.mu.Unlock()
	path, tokens := makePolicy(t)
	root := t.TempDir()
	f := &identityFixture{provider: p, roots: x509.NewCertPool(), recoveryFixture: recoveryFixture{
		root: root, source: filepath.Join(root, "source"), policy: path, secret: filepath.Join(root, "admin.token"), tokens: tokens,
	}}
	f.roots.AddCert(ts.Certificate())
	policy := leasePolicy(t, path)
	policy.Identity = "identity.json"
	writeLeasePolicy(t, path, policy)
	if err := os.WriteFile(f.secret, []byte(tokens["admin"]), 0600); err != nil {
		t.Fatal(err)
	}
	scope := identity.Scope(policy.Scope)
	cfg := identity.Config{Schema: identity.ConfigSchema, Scope: scope, Issuer: ts.URL, ClientID: "workspace",
		AuthorizationURL: ts.URL + "/authorize", TokenURL: ts.URL + "/token", JWKSURL: ts.URL + "/keys", TenantClaim: "tid", TenantValue: "acme-eu", Directory: "directory.json"}
	var users []identity.User
	var groups []identity.Group
	for _, a := range policy.Users {
		user, group := "user-"+a.Role, "group-"+a.Role
		cfg.Users = append(cfg.Users, identity.Binding{Subject: "subject-" + a.Role, UserID: user, Account: a.Name})
		cfg.Groups = append(cfg.Groups, identity.RoleBinding{GroupID: group, Role: a.Role})
		users = append(users, identity.User{Schemas: []string{identity.UserSchema}, ID: user, Active: true})
		groups = append(groups, identity.Group{Schemas: []string{identity.GroupSchema}, ID: group, Members: []identity.Member{{Type: "User", Value: user}}})
	}
	now := time.Now().UTC().Truncate(time.Second)
	f.cfg = cfg
	f.dir = identity.Directory{Schema: identity.DirectorySchema, Scope: scope, Issuer: ts.URL, TenantValue: cfg.TenantValue, Generation: 1,
		AsOf: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Complete: true, Users: directoryList(users), Groups: directoryList(groups)}
	cfgPath := filepath.Join(filepath.Dir(path), policy.Identity)
	writeIdentity(t, cfgPath, cfg)
	f.writeDirectory(t)
	f.s, err = newSession(f.source, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if f.s != nil {
			f.close(t)
		}
	})
	f.s.access.directory, err = identity.OpenWithRoots(cfgPath, scope, f.roots)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *identityFixture) writeDirectory(t *testing.T) {
	t.Helper()
	writeIdentity(t, filepath.Join(filepath.Dir(f.policy), f.cfg.Directory), f.dir)
}

func (f *identityFixture) close(t *testing.T) {
	t.Helper()
	if err := f.s.close(); err != nil {
		t.Fatal(err)
	}
	f.s = nil
}

func (f *identityFixture) account(role string) {
	f.provider.mu.Lock()
	f.provider.subject = "subject-" + role
	f.provider.mu.Unlock()
}

func (f *identityFixture) request(method, path, token, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = localHost
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if method == "POST" {
		req.Header.Set("Origin", "http://"+localHost)
		req.Header.Set("X-CatchClaw-Session", "synthetic")
	}
	if strings.HasPrefix(path, identity.CallbackPath) {
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Sec-Fetch-Dest", "document")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
	}
	if edit != nil {
		edit(req)
	}
	res := httptest.NewRecorder()
	f.s.handler(localHost).ServeHTTP(res, req)
	return res
}

const identityStart = "/api/identity/start"
const identityFinish = "/api/identity/finish"
const identityLogout = "/api/identity/logout"

func (f *identityFixture) begin(t *testing.T) (identity.Start, string) {
	t.Helper()
	res := f.request("POST", identityStart, "", "", nil)
	var start identity.Start
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &start) != nil || start.Proof == "" || !strings.HasPrefix(start.AuthorizationURL, f.cfg.AuthorizationURL+"?") || strings.Contains(start.AuthorizationURL, start.Proof) {
		t.Fatalf("login start rejected (%d)", res.Code)
	}
	consent := httptest.NewRecorder()
	f.provider.ServeHTTP(consent, httptest.NewRequest("GET", start.AuthorizationURL, nil))
	location, err := url.Parse(consent.Header().Get("Location"))
	if consent.Code != 302 || err != nil || location.Host != localHost || location.Path != identity.CallbackPath {
		t.Fatal("consent rejected")
	}
	return start, location.RequestURI()
}

func (f *identityFixture) login(t *testing.T, role string) string {
	t.Helper()
	f.account(role)
	start, path := f.begin(t)
	if res := f.request("GET", path, "", "", nil); res.Code != 200 {
		t.Fatal("callback rejected")
	}
	res := f.request("POST", identityFinish, "", start.Proof, nil)
	var session identity.Session
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &session) != nil || !strings.HasPrefix(session.Token, "ccid_") || strings.Contains(res.Body.String(), "provider-") {
		t.Fatalf("login failed (%d)", res.Code)
	}
	return session.Token
}
