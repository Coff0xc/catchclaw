// Package identity provides opt-in, single-workspace OIDC sign-in with
// direct SCIM group and local policy checks. It never issues a provider
// credential or accepts a provider token from the browser.
package identity

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/url"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	ConfigSchema    = "catchclaw.identity/v1"
	DirectorySchema = "catchclaw.scim-snapshot/v1"
	CallbackPath    = "/api/identity/callback"
	ListSchema      = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	UserSchema      = "urn:ietf:params:scim:schemas:core:2.0:User"
	GroupSchema     = "urn:ietf:params:scim:schemas:core:2.0:Group"

	maxFlows    = 32
	maxSessions = 256
	flowTTL     = 3 * time.Minute
	codeTTL     = time.Minute
	sessionTTL  = 15 * time.Minute
)

var (
	ErrConfig    = errors.New("invalid or changed scoped identity configuration")
	ErrDirectory = errors.New("a complete current scoped directory is required")
	ErrFlow      = errors.New("start a new local sign-in")
	ErrDenied    = errors.New("identity, directory or local authorization not accepted")
)

type Scope struct {
	TenantID    string `json:"tenant_id"`
	Region      string `json:"region"`
	Environment string `json:"environment"`
}

// Account.Revision is an opaque, non-secret local authorization revision.
// Do not pass a login token, its digest or any other credential here.
type Account struct {
	Name, Role, Revision string
	Expires              time.Time
	Revoked              bool
}

type Policy struct {
	Scope    Scope
	Accounts []Account
}

type Grant struct {
	Name, Role, Revision string
	// Binding also pins the full directory generation for handoffs. A
	// remove-and-rejoin cycle must not reactivate a past approval.
	Binding string
	Expires time.Time
}

type Start struct {
	AuthorizationURL string `json:"authorization_url"`
	Proof            string `json:"proof"`
}

type Session struct {
	Token string `json:"token"`
	Grant Grant  `json:"-"`
}

type login struct {
	host, state, nonce, verifier, code string
	snapshotID                         string
	expires                            time.Time
}

type signedInGrant struct {
	Grant
	authenticatedAt int64
}

type Client struct {
	mu                     sync.Mutex
	config                 Config
	path, configID, source string
	realm                  string
	rawConfigID            string
	rawSnapshotID          string
	generation             uint64
	asOf                   time.Time
	snapshotID             string
	conflict               bool
	members                map[string]RoleBinding
	expiry                 time.Time
	configBad              bool
	flows                  map[string]login
	exchanging             int
	sessions               map[string]signedInGrant
	logouts                map[string]int64
	lastBrokerSecond       int64
	roots                  *x509.CertPool
	now                    func() time.Time
	host                   string
}

// Open validates both local files without contacting a provider. An explicit
// deployment change requires a fresh client and therefore fresh local sessions.
func Open(path string, scope Scope) (*Client, error) {
	return OpenWithRoots(path, scope, nil)
}

// OpenWithRoots accepts a dedicated CA pool only for IPv4 loopback TLS
// integration tests. A nil pool uses system roots. Verification stays on.
func OpenWithRoots(path string, scope Scope, roots *x509.CertPool) (*Client, error) {
	c := &Client{path: path, now: time.Now, flows: map[string]login{}, sessions: map[string]signedInGrant{}}
	if roots != nil {
		c.roots = roots.Clone()
	}
	raw, err := readDocument(path, maxConfigBytes)
	if err != nil {
		return nil, ErrConfig
	}
	digest, err := decodeDocument(raw, &c.config)
	if err != nil || !c.config.valid(scope) || roots != nil && !loopback(httpsOrigin(c.config.Issuer)) {
		return nil, ErrConfig
	}
	c.configID = digest
	c.rawConfigID = evidence.HashBytes(raw)
	c.realm, err = evidence.HashValue(struct {
		Scope       Scope  `json:"scope"`
		Issuer      string `json:"issuer"`
		ClientID    string `json:"client_id"`
		TenantClaim string `json:"tenant_claim"`
		TenantValue string `json:"tenant_value"`
	}{scope, c.config.Issuer, c.config.ClientID, c.config.TenantClaim, c.config.TenantValue})
	if err != nil {
		return nil, ErrConfig
	}
	if c.config.Schema == BrokerConfigSchema {
		c.realm, err = evidence.HashValue(struct {
			DirectRealm string
			Schema      string
			Users       []Binding
			Broker      []BrokerBinding
		}{c.realm, c.config.Schema, c.config.Users, c.config.Broker})
		if err != nil {
			return nil, ErrConfig
		}
	}
	c.source = c.config.source(path)
	if c.refresh(c.now()) != nil {
		return nil, ErrDirectory
	}
	return c, nil
}

// Realm is the stable, non-secret workspace identity. Broker mode also
// pins the ordered local and upstream bindings used by the logout bookmark.
func (c *Client) Realm() string { return c.realm }

func (c *Client) prune(now time.Time) {
	for id, f := range c.flows {
		if !now.Before(f.expires) {
			delete(c.flows, id)
		}
	}
	for id, g := range c.sessions {
		if !now.Before(g.Expires) {
			delete(c.sessions, id)
		}
	}
}

// Begin takes the host of the already bound listener, never a redirect URI
// from an untrusted query. Only the proof travels back via the same browser
// tab. The nonce is sent in the URL, the PKCE verifier stays local.
func (c *Client) Begin(host string) (Start, error) {
	if !loopback(host) {
		return Start{}, ErrFlow
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.prune(now)
	if c.host != "" && c.host != host || len(c.flows)+c.exchanging >= maxFlows {
		return Start{}, ErrFlow
	}
	if err := c.refresh(now); err != nil {
		return Start{}, err
	}
	c.host = host
	proof := rand.Text()
	f := login{
		host: host, state: rand.Text(), nonce: rand.Text(), verifier: oauth2.GenerateVerifier(),
		snapshotID: c.snapshotID, expires: now.Add(flowTTL),
	}
	c.flows[evidence.HashBytes([]byte(proof))] = f
	conf := c.config.oauth(host)
	target := conf.AuthCodeURL(f.state, oidc.Nonce(f.nonce), oauth2.S256ChallengeOption(f.verifier))
	return Start{AuthorizationURL: target, Proof: proof}, nil
}

// Callback does not redeem the code. It consumes a matching state at most
// once. The browser must separately prove it initiated this flow.
func (c *Client) Callback(host, rawQuery string) error {
	if !loopback(host) || len(rawQuery) > 8192 {
		return ErrFlow
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil || len(query["state"]) != 1 {
		return ErrFlow
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.prune(now)
	for id, f := range c.flows {
		if f.host != host || f.state != query.Get("state") || f.code != "" {
			continue
		}
		delete(c.flows, id)
		if len(query) != 3 || len(query["iss"]) != 1 || query.Get("iss") != c.config.Issuer ||
			len(query["code"]) != 1 || !printable(query.Get("code"), 4096) {
			return ErrFlow
		}
		f.code = query.Get("code")
		f.state = ""
		if limit := now.Add(codeTTL); limit.Before(f.expires) {
			f.expires = limit
		}
		c.flows[id] = f
		return nil
	}
	return ErrFlow
}

// Finish consumes a one-time browser proof. No client or workbench lock
// is held during the HTTPS exchange. The caller checks its live policy
// again using Current before publishing the local bearer.
func (c *Client) Finish(ctx context.Context, host, proof string, p Policy) (Session, error) {
	if !loopback(host) || !printable(proof, 128) || ctx.Err() != nil {
		return Session{}, ErrFlow
	}
	id := evidence.HashBytes([]byte(proof))
	c.mu.Lock()
	now := c.now()
	c.prune(now)
	f, ok := c.flows[id]
	if ok {
		delete(c.flows, id)
	}
	if !ok || f.host != host || f.code == "" || len(c.sessions) >= maxSessions {
		c.mu.Unlock()
		return Session{}, ErrFlow
	}
	before, err := c.permissions(p, now)
	if err != nil {
		c.mu.Unlock()
		return Session{}, err
	}
	if len(before) == 0 || f.snapshotID != c.snapshotID {
		c.mu.Unlock()
		return Session{}, ErrDenied
	}
	c.exchanging++
	c.mu.Unlock()

	idToken, err := c.exchange(ctx, f)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.exchanging--
	if err != nil {
		return Session{}, ErrDenied
	}
	now = c.now()
	if ctx.Err() != nil || !now.Before(f.expires) || !now.Before(idToken.expires) || len(c.sessions) >= maxSessions {
		return Session{}, ErrFlow
	}
	grants, err := c.permissions(p, now)
	if err != nil {
		return Session{}, err
	}
	g, ok := grants[idToken.subject]
	if !ok || g != before[idToken.subject] || f.snapshotID != c.snapshotID {
		return Session{}, ErrDenied
	}
	if idToken.expires.Before(g.Expires) {
		g.Expires = idToken.expires
	}
	if end := now.Add(sessionTTL); end.Before(g.Expires) {
		g.Expires = end
	}
	session := signedInGrant{Grant: g, authenticatedAt: idToken.authenticatedAt}
	if session.retired(c.logouts) {
		return Session{}, ErrDenied
	}
	token := "ccid_" + rand.Text()
	c.sessions[evidence.HashBytes([]byte(token))] = session
	return Session{Token: token, Grant: g}, nil
}

// Current takes the digest of the locally generated bearer. No IdP token
// is retained, used as a session handle or passed to this method.
func (c *Client) Current(digest string, p Policy) (Grant, bool) {
	g, _, ok := c.Authorize(digest, p)
	return g, ok
}

// Authorize reads one directory snapshot for both the operator and all
// eligible accounts. The workbench still checks each required permission.
func (c *Client) Authorize(digest string, p Policy) (Grant, []Grant, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.sessions[digest]; !ok {
		return Grant{}, nil, false
	}
	grants, err := c.permissions(p, c.now())
	g, ok := c.sessions[digest]
	if err != nil || !ok {
		return Grant{}, nil, false
	}
	return g.Grant, c.ordered(grants), true
}

// Eligible also works without a signed-in browser, for assignment and
// scheduler eligibility. Its results never authenticate a user.
func (c *Client) Eligible(p Policy) ([]Grant, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	grants, err := c.permissions(p, c.now())
	if err != nil {
		return nil, err
	}
	return c.ordered(grants), nil
}

func (c *Client) ordered(grants map[string]Grant) []Grant {
	out := make([]Grant, 0, len(grants))
	for _, binding := range c.config.Users {
		if g, ok := grants[binding.Subject]; ok {
			out = append(out, g)
		}
	}
	return out
}

func (c *Client) Logout(digest string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.sessions, digest)
}
