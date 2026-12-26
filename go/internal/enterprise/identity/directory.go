package identity

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	maxConfigBytes    = 128 << 10
	maxDirectoryBytes = 1 << 20
	maxAccounts       = 256
	maxUsers          = 4096
	maxGroups         = 512
)

type Config struct {
	Schema           string          `json:"schema"`
	Scope            Scope           `json:"scope"`
	Issuer           string          `json:"issuer"`
	ClientID         string          `json:"client_id"`
	AuthorizationURL string          `json:"authorization_url"`
	TokenURL         string          `json:"token_url"`
	JWKSURL          string          `json:"jwks_url"`
	TenantClaim      string          `json:"tenant_claim"`
	TenantValue      string          `json:"tenant_value"`
	Directory        string          `json:"directory"`
	Users            []Binding       `json:"users"`
	Groups           []RoleBinding   `json:"groups"`
	Broker           []BrokerBinding `json:"broker,omitempty"`
}

type Binding struct {
	Subject string `json:"subject"`
	UserID  string `json:"user_id"`
	Account string `json:"account"`
}

type RoleBinding struct {
	GroupID string `json:"group_id"`
	Role    string `json:"role"`
}

// List is a single complete projection of one SCIM ListResponse. Cursors,
// filtering and incremental patches must be resolved outside this profile.
type List[T any] struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []T      `json:"Resources"`
}

type User struct {
	Schemas []string `json:"schemas"`
	ID      string   `json:"id"`
	Active  bool     `json:"active"`
}

type Group struct {
	Schemas []string `json:"schemas"`
	ID      string   `json:"id"`
	Members []Member `json:"members"`
}

type Member struct {
	Value string `json:"value"`
	Type  string `json:"type"`
}

type Directory struct {
	Schema      string          `json:"schema"`
	Scope       Scope           `json:"scope"`
	Issuer      string          `json:"issuer"`
	TenantValue string          `json:"tenant_value"`
	Generation  uint64          `json:"generation"`
	AsOf        time.Time       `json:"as_of"`
	ExpiresAt   time.Time       `json:"expires_at"`
	Complete    bool            `json:"complete"`
	Users       List[User]      `json:"users"`
	Groups      List[Group]     `json:"groups"`
	Broker      *BrokerSnapshot `json:"broker,omitempty"`
}

func printable(v string, max int) bool {
	return len(v) > 0 && len(v) <= max && strings.IndexFunc(v, func(r rune) bool { return r < '!' || r > '~' }) < 0
}

func opaque(v string) bool {
	return printable(v, 255) && !strings.ContainsAny(v, "@?#\\")
}

func validRole(v string) bool {
	return v == "viewer" || v == "reviewer" || v == "operator" || v == "admin"
}

func loopback(host string) bool {
	ip, raw, err := net.SplitHostPort(host)
	port, e := strconv.Atoi(raw)
	return err == nil && e == nil && ip == "127.0.0.1" && port > 0 && port <= 65535 && host == "127.0.0.1:"+strconv.Itoa(port)
}

func httpsOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		raw != u.String() || !printable(raw, 2048) || strings.ContainsAny(raw, "\\?#%") || strings.HasSuffix(u.Host, ":") {
		return ""
	}
	if u.Port() != "" {
		n, err := strconv.Atoi(u.Port())
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != u.Port() {
			return ""
		}
	}
	if p := strings.TrimSuffix(u.Path, "/"); p != "" && path.Clean(p) != p {
		return ""
	}
	return u.Host
}

func (c Config) source(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), c.Directory)
}

func (c Config) valid(scope Scope) bool {
	origin := httpsOrigin(c.Issuer)
	if !c.validBroker() || c.Scope != scope || !ingest.EvidenceReference(scope.TenantID) ||
		!ingest.EvidenceReference(scope.Region) || !ingest.EvidenceReference(scope.Environment) ||
		!opaque(c.ClientID) || !ingest.EvidenceReference(c.TenantClaim) || !opaque(c.TenantValue) ||
		!ingest.EvidenceReference(c.Directory) || !filepath.IsLocal(c.Directory) || strings.Contains(c.Directory, ":") || strings.HasSuffix(c.Directory, ".") ||
		origin == "" || len(c.Users) == 0 || len(c.Users) > maxAccounts || len(c.Groups) == 0 || len(c.Groups) > maxGroups {
		return false
	}
	switch strings.ToLower(c.TenantClaim) {
	case "iss", "sub", "aud", "exp", "nbf", "iat", "azp", "nonce", "at_hash", "acr", "amr", "email", "email_verified", "name", "preferred_username", "auth_time", providerClaim, upstreamClaim:
		return false
	}
	routes := map[string]bool{}
	for _, e := range []string{c.AuthorizationURL, c.TokenURL, c.JWKSURL} {
		if httpsOrigin(e) != origin || routes[e] {
			return false
		}
		routes[e] = true
	}
	subjects, users, names := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, b := range c.Users {
		if !opaque(b.Subject) || !opaque(b.UserID) || !ingest.EvidenceReference(b.Account) ||
			subjects[b.Subject] || users[b.UserID] || names[b.Account] {
			return false
		}
		subjects[b.Subject], users[b.UserID], names[b.Account] = true, true, true
	}
	groups := map[string]bool{}
	for _, g := range c.Groups {
		if !opaque(g.GroupID) || !validRole(g.Role) || groups[g.GroupID] || users[g.GroupID] {
			return false
		}
		groups[g.GroupID] = true
	}
	return true
}

// Re-read stable, bounded regular files each time. Modification times and
// sizes are never freshness indicators or cache keys.
func readDocument(name string, max int64) ([]byte, error) {
	before, err := os.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > max {
		return nil, ErrDirectory
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, ErrDirectory
	}
	defer f.Close()
	held, err := f.Stat()
	if err != nil || !os.SameFile(before, held) {
		return nil, ErrDirectory
	}
	raw := make([]byte, before.Size())
	_, err = io.ReadFull(f, raw)
	after, statErr := os.Lstat(name)
	if err != nil || statErr != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) ||
		before.Size() != after.Size() {
		return nil, ErrDirectory
	}
	return raw, nil
}

// Reject unknown fields, missing fields, duplicate JSON keys and case aliases
// before relying on the contents of any newly observed file.
func decodeDocument(raw []byte, v any) (string, error) {
	if !utf8.Valid(raw) || !json.Valid(raw) ||
		bytes.Count(raw, []byte("{")) > 20000 || bytes.Count(raw, []byte("[")) > 10000 || bytes.Count(raw, []byte(",")) > 80000 {
		return "", ErrDirectory
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return "", ErrDirectory
	}
	actual, err := evidence.HashJSON(raw)
	expected, e := evidence.HashValue(v)
	if err != nil || e != nil || expected != actual {
		return "", ErrDirectory
	}
	return actual, nil
}

func schema(s []string, want string) bool { return len(s) == 1 && s[0] == want }

func (l List[T]) full(max int) bool {
	return schema(l.Schemas, ListSchema) && l.StartIndex == 1 && l.TotalResults == len(l.Resources) &&
		l.ItemsPerPage == len(l.Resources) && l.Resources != nil && l.TotalResults <= max
}

// An active user has one direct, mapped group or no grant. Conflict between
// mapped groups is never resolved by choosing the most privileged group.
func (d *Directory) members(cfg Config) (map[string]RoleBinding, error) {
	if !d.Complete || !d.Users.full(maxUsers) || !d.Groups.full(maxGroups) {
		return nil, ErrDirectory
	}
	active := map[string]bool{}
	for _, u := range d.Users.Resources {
		if _, exists := active[u.ID]; exists || !opaque(u.ID) || !schema(u.Schemas, UserSchema) {
			return nil, ErrDirectory
		}
		active[u.ID] = u.Active
	}
	mapped := map[string]RoleBinding{}
	for _, m := range cfg.Groups {
		mapped[m.GroupID] = m
	}
	groups := map[string]bool{}
	assigned := map[string]RoleBinding{}
	for _, g := range d.Groups.Resources {
		_, user := active[g.ID]
		if !opaque(g.ID) || user || groups[g.ID] || !schema(g.Schemas, GroupSchema) || g.Members == nil || len(g.Members) > maxUsers {
			return nil, ErrDirectory
		}
		groups[g.ID] = true
		seen := map[string]bool{}
		for _, m := range g.Members {
			enabled, exists := active[m.Value]
			if !exists || m.Type != "User" || seen[m.Value] {
				return nil, ErrDirectory
			}
			seen[m.Value] = true
			role, configured := mapped[g.ID]
			if !configured || !enabled {
				continue
			}
			if _, claimed := assigned[m.Value]; claimed {
				assigned[m.Value] = RoleBinding{}
			} else {
				assigned[m.Value] = role
			}
		}
	}
	return assigned, nil
}

func (c *Client) sameConfig() bool {
	if c.configBad {
		return false
	}
	raw, err := readDocument(c.path, maxConfigBytes)
	if err != nil {
		return false
	}
	key := evidence.HashBytes(raw)
	if key != c.rawConfigID {
		id, err := decodeDocument(raw, &Config{})
		if err != nil || id != c.configID {
			return false
		}
		c.rawConfigID = key
	}
	return true
}

// All state is per client. Refuse a stale or partial snapshot without
// interpreting missing rows as a mass deprovision. A same-version conflict
// pauses use until the writer supplies a newer complete snapshot.
func (c *Client) refresh(now time.Time) error {
	if !c.sameConfig() {
		clear(c.sessions)
		clear(c.flows)
		c.configBad = true
		return ErrConfig
	}
	if c.config.Schema == BrokerConfigSchema {
		// Match the precision of the signed auth_time and the logout feed.
		// A backwards wall clock cannot extend an existing broker session.
		if now.Unix() < c.lastBrokerSecond {
			return ErrDirectory
		}
		c.lastBrokerSecond = now.Unix()
	}
	raw, err := readDocument(c.source, maxDirectoryBytes)
	if err != nil {
		return ErrDirectory
	}
	key := evidence.HashBytes(raw)
	if key == c.rawSnapshotID {
		if c.conflict || now.Before(c.asOf) || !now.Before(c.expiry) {
			return ErrDirectory
		}
		return nil
	}
	var d Directory
	snapshot, err := decodeDocument(raw, &d)
	if err != nil || d.Scope != c.config.Scope || d.Issuer != c.config.Issuer ||
		d.TenantValue != c.config.TenantValue || d.Generation == 0 || d.Generation > 1<<53-1 ||
		d.AsOf.IsZero() || d.AsOf.Location() != time.UTC || d.ExpiresAt.Location() != time.UTC || d.AsOf.After(now) ||
		!now.Before(d.ExpiresAt) || d.ExpiresAt.Sub(d.AsOf) > 24*time.Hour || d.AsOf.Before(c.asOf) || d.Generation < c.generation {
		return ErrDirectory
	}
	logouts, err := d.brokerLogouts(c.config, c.logouts)
	if err != nil {
		return err
	}
	if d.Generation == c.generation {
		if c.conflict || snapshot != c.snapshotID {
			clear(c.sessions)
			clear(c.flows)
			c.conflict = true
			return ErrDirectory
		}
		c.rawSnapshotID = key
		return nil
	}
	members, err := d.members(c.config)
	if err != nil {
		return err
	}
	// Revoke every old session affected by the observed transition, even
	// when it was someone else's request that noticed the change first.
	changed := map[string]bool{}
	for _, b := range c.config.Users {
		if c.members[b.UserID] != members[b.UserID] {
			changed[b.Account] = true
		}
	}
	for key, session := range c.sessions {
		if changed[session.Name] || session.retired(logouts) {
			delete(c.sessions, key)
		}
	}
	c.rawSnapshotID = key
	c.members = members
	c.logouts = logouts
	c.generation, c.snapshotID, c.asOf, c.expiry, c.conflict = d.Generation, snapshot, d.AsOf, d.ExpiresAt, false
	return nil
}

func (c *Client) permissions(p Policy, now time.Time) (map[string]Grant, error) {
	if p.Scope != c.config.Scope || len(p.Accounts) > maxAccounts {
		return nil, ErrDenied
	}
	if err := c.refresh(now); err != nil {
		return nil, err
	}
	accounts := map[string]Account{}
	for _, a := range p.Accounts {
		if !ingest.EvidenceReference(a.Name) || !validRole(a.Role) || !printable(a.Revision, 256) ||
			accounts[a.Name].Name != "" || a.Expires.IsZero() {
			return nil, ErrDenied
		}
		accounts[a.Name] = a
	}
	allowed, byName := map[string]Grant{}, map[string]Grant{}
	for _, b := range c.config.Users {
		a, ok := accounts[b.Account]
		group := c.members[b.UserID]
		if !ok || a.Revoked || !now.Before(a.Expires) || a.Role != group.Role {
			continue
		}
		rev, err := evidence.HashValue(struct {
			ConfigID, Group string
			Account         Account
		}{c.configID, group.GroupID, a})
		if err != nil {
			return nil, ErrDenied
		}
		until := a.Expires
		if c.expiry.Before(until) {
			until = c.expiry
		}
		binding := evidence.HashBytes([]byte(rev + ":" + c.snapshotID))
		g := Grant{Name: a.Name, Role: a.Role, Revision: rev, Binding: binding, Expires: until}
		allowed[b.Subject], byName[a.Name] = g, g
	}
	c.prune(now)
	for id, session := range c.sessions {
		current := byName[session.Name]
		if session.Revision != current.Revision || session.Role != current.Role || session.Expires.After(current.Expires) {
			delete(c.sessions, id)
		}
	}
	return allowed, nil
}
