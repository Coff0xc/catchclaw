package identity

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

const (
	BrokerConfigSchema    = "catchclaw.identity-broker/v1"
	BrokerDirectorySchema = "catchclaw.scim-broker-snapshot/v1"
	providerClaim         = "catchclaw_upstream_provider"
	upstreamClaim         = "catchclaw_upstream_subject"
)

// BrokerBinding uses two stable upstream identifiers from the broker's
// verified ID token. The local account and SCIM row are pinned by Users.
type BrokerBinding struct {
	Subject         string `json:"subject"`
	ProviderID      string `json:"provider_id"`
	UpstreamSubject string `json:"upstream_subject"`
}

// BrokerSnapshot is a complete, operator-authenticated directory projection.
// It is never populated from the callback, a browser or a provider logout URL.
type BrokerSnapshot struct {
	ClientID    string      `json:"client_id"`
	TenantClaim string      `json:"tenant_claim"`
	Bindings    []BrokerRow `json:"bindings"`
}

type BrokerRow struct {
	BrokerBinding
	UserID        string `json:"user_id"`
	LogoutThrough int64  `json:"logout_through"`
}

func (c Config) validBroker() bool {
	if c.Schema == ConfigSchema {
		return c.Broker == nil
	}
	if c.Schema != BrokerConfigSchema || len(c.Broker) == 0 || len(c.Broker) > maxAccounts || len(c.Broker) != len(c.Users) {
		return false
	}
	seen := map[[2]string]bool{}
	for i, b := range c.Broker {
		key := [2]string{b.ProviderID, b.UpstreamSubject}
		if b.Subject != c.Users[i].Subject || !opaque(b.ProviderID) || !opaque(b.UpstreamSubject) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

// A reissued token may still represent an old login. Compare the original
// authentication time, never iat, to the operator's cumulative logout time.
func (c Config) authenticationTime(subject string, issued time.Time, claims map[string]json.RawMessage) (int64, bool) {
	if c.Schema == ConfigSchema {
		return 0, true
	}
	auth, ok := dateClaim(claims["auth_time"])
	if !ok || auth.After(issued) {
		return 0, false
	}
	for _, b := range c.Broker {
		if b.Subject == subject && claimString(claims[providerClaim], b.ProviderID) && claimString(claims[upstreamClaim], b.UpstreamSubject) {
			return auth.Unix(), true
		}
	}
	return 0, false
}

// Validate every slot before changing any session. A partial, foreign or
// delayed projection cannot move a cutoff to a sibling account.
func (d Directory) brokerLogouts(cfg Config, previous map[string]int64) (map[string]int64, error) {
	if cfg.Schema == ConfigSchema {
		if d.Schema != DirectorySchema || d.Broker != nil {
			return nil, ErrDirectory
		}
		return nil, nil
	}
	b := d.Broker
	if d.Schema != BrokerDirectorySchema || b == nil || b.ClientID != cfg.ClientID ||
		b.TenantClaim != cfg.TenantClaim || len(b.Bindings) != len(cfg.Broker) {
		return nil, ErrDirectory
	}
	out := make(map[string]int64, len(b.Bindings))
	for i, row := range b.Bindings {
		user := cfg.Users[i]
		if row.BrokerBinding != cfg.Broker[i] || row.UserID != user.UserID ||
			row.LogoutThrough < previous[user.Account] || row.LogoutThrough > d.AsOf.Unix() {
			return nil, ErrDirectory
		}
		out[user.Account] = row.LogoutThrough
	}
	return out, nil
}

func (g signedInGrant) retired(logouts map[string]int64) bool {
	if logouts == nil {
		return g.authenticatedAt != 0
	}
	through, ok := logouts[g.Name]
	return !ok || g.authenticatedAt <= through
}

// Broker workspaces pin the ordered mapping in Realm. Keep the bookmark
// comparable, bounded and free of identifiers. Zero means no known logout.
func (c *Client) logoutBookmark() string {
	if c.config.Schema == ConfigSchema {
		return ""
	}
	values := make([]string, len(c.config.Users))
	for i, user := range c.config.Users {
		values[i] = strconv.FormatInt(c.logouts[user.Account], 10)
	}
	return strings.Join(values, ",")
}

func (v DirectoryVersion) cutoffs() ([]int64, bool) {
	if v.BrokerLogouts == "" {
		return nil, true
	}
	if len(v.BrokerLogouts) > 13*maxAccounts || strings.Count(v.BrokerLogouts, ",") >= maxAccounts {
		return nil, false
	}
	values := strings.Split(v.BrokerLogouts, ",")
	cutoffs := make([]int64, len(values))
	for i, s := range values {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 || n > v.AsOf.Unix() || strconv.FormatInt(n, 10) != s {
			return nil, false
		}
		cutoffs[i] = n
	}
	return cutoffs, true
}

// ValidBrokerLogouts checks the bookmark without loading any external source.
func (v DirectoryVersion) ValidBrokerLogouts() bool {
	_, ok := v.cutoffs()
	return ok
}

// PreservesBrokerLogouts applies only within the same workspace realm. A
// newer directory generation alone must not revive a retired authentication.
func (v DirectoryVersion) PreservesBrokerLogouts(old DirectoryVersion) bool {
	next, ok := v.cutoffs()
	previous, valid := old.cutoffs()
	if !ok || !valid || len(next) != len(previous) {
		return false
	}
	for i, n := range next {
		if n < previous[i] {
			return false
		}
	}
	return true
}
