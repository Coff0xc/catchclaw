package identity

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// Include the mandatory two file reads and the local policy intersection.
// No provider request, browser session, or live account is needed.
func BenchmarkEligibleSnapshot(b *testing.B) {
	benchmarkEligible(b, false)
}

// Retain a reproducible comparison with full decoding on the same bytes.
// Only this benchmark resets the byte fingerprints between calls.
func BenchmarkEligibleFullDecode(b *testing.B) {
	benchmarkEligible(b, true)
}

func benchmarkEligible(b *testing.B, full bool) {
	scope := Scope{"example-enterprise", "eu-demo", "prod-sim"}
	const issuer = "https://idp.invalid"
	cfg := Config{
		Schema: ConfigSchema, Scope: scope, Issuer: issuer, ClientID: "desktop", AuthorizationURL: issuer + "/auth",
		TokenURL: issuer + "/token", JWKSURL: issuer + "/keys", TenantClaim: "tid", TenantValue: "demo", Directory: "directory.json",
		Groups: []RoleBinding{{"group", "operator"}},
	}
	now := time.Now().UTC()
	policy := Policy{Scope: scope}
	users := make([]User, 2048)
	members := make([]Member, len(users))
	for i := range users {
		id := fmt.Sprintf("user-%04d", i)
		users[i] = User{[]string{UserSchema}, id, true}
		members[i] = Member{id, "User"}
		if i < 64 {
			cfg.Users = append(cfg.Users, Binding{"sub-" + id, id, id})
			policy.Accounts = append(policy.Accounts, Account{id, "operator", "r1", now.Add(time.Hour), false})
		}
	}
	d := Directory{Schema: DirectorySchema, Scope: scope, Issuer: issuer, TenantValue: cfg.TenantValue, Generation: 1, AsOf: now, ExpiresAt: now.Add(time.Hour), Complete: true,
		Users: list(users...), Groups: list(Group{[]string{GroupSchema}, "group", members})}
	path := filepath.Join(b.TempDir(), "identity.json")
	raw, err := json.Marshal(d)
	if err != nil {
		b.Fatal(err)
	}
	writeJSON(b, path, cfg)
	writeBytes(b, cfg.source(path), raw)
	c, err := Open(path, scope)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	for b.Loop() {
		if full {
			c.rawConfigID, c.rawSnapshotID = "", ""
		}
		grants, err := c.Eligible(policy)
		if err != nil || len(grants) != len(policy.Accounts) {
			b.Fatal("wrong eligible population", err)
		}
	}
}
