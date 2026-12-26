package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The existing loopback TLS fixture still performs the actual code, PKCE,
// callback and token exchange. Only the test issuer supplies these claims.
type brokerSigner struct {
	jose.Signer
	authTime int64
}

func (b brokerSigner) Sign(raw []byte) (*jose.JSONWebSignature, error) {
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, err
	}
	subject, _ := claims["sub"].(string)
	claims["catchclaw_upstream_provider"] = "upstream-test-only"
	claims["catchclaw_upstream_subject"] = "persistent-" + subject
	claims["auth_time"] = b.authTime
	claims["email"] = "same@example.invalid"
	out, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	return b.Signer.Sign(out)
}

func brokerFixture(t *testing.T) (*identityFixture, func(int64), int) {
	t.Helper()
	f := newIdentityFixture(t)
	f.close(t)
	// A direct OIDC journal cannot be reinterpreted as a broker journal.
	f.source = filepath.Join(f.root, "broker")
	f.cfg.Schema = identity.BrokerConfigSchema
	f.dir.Schema = identity.BrokerDirectorySchema
	f.dir.Broker = &identity.BrokerSnapshot{ClientID: f.cfg.ClientID, TenantClaim: f.cfg.TenantClaim}
	operator := -1
	for i, user := range f.cfg.Users {
		binding := identity.BrokerBinding{Subject: user.Subject, ProviderID: "upstream-test-only", UpstreamSubject: "persistent-" + user.Subject}
		f.cfg.Broker = append(f.cfg.Broker, binding)
		f.dir.Broker.Bindings = append(f.dir.Broker.Bindings, identity.BrokerRow{BrokerBinding: binding, UserID: user.UserID})
		if user.Subject == "subject-operator" {
			operator = i
		}
	}
	if operator < 0 {
		t.Fatal("missing fixture user")
	}
	writeIdentity(t, filepath.Join(filepath.Dir(f.policy), "identity.json"), f.cfg)
	f.writeDirectory(t)
	f.openBroker(t)
	original := f.provider.signer
	sign := func(authTime int64) {
		f.provider.mu.Lock()
		defer f.provider.mu.Unlock()
		f.provider.signer = original
		if authTime != 0 {
			f.provider.signer = brokerSigner{Signer: original, authTime: authTime}
		}
	}
	sign(f.dir.AsOf.Unix())
	return f, sign, operator
}

func (f *identityFixture) openBroker(t *testing.T) {
	t.Helper()
	s, err := newSession(f.source, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	f.s = s
	cfgPath := filepath.Join(filepath.Dir(f.policy), "identity.json")
	f.s.access.directory, err = identity.OpenWithRoots(cfgPath, f.cfg.Scope, f.roots)
	if err != nil {
		t.Fatal(err)
	}
}

func (f *identityFixture) rejectBrokerLogin(t *testing.T) {
	t.Helper()
	f.account("operator")
	start, path := f.begin(t)
	if res := f.request("GET", path, "", "", nil); res.Code != 200 {
		t.Fatal("callback")
	}
	res := f.request("POST", identityFinish, "", start.Proof, func(r *http.Request) {
		r.Header.Set("X-Upstream-Provider", "upstream-test-only")
		r.Header.Set("X-Upstream-Subject", "persistent-subject-operator")
	})
	if res.Code != 403 || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected broker error status %d", res.Code)
	}
	for _, secret := range []string{"upstream-test-only", "persistent-", start.Proof, "provider-token", "subject-", "same@example.invalid", "ccid_", f.cfg.Issuer} {
		if strings.Contains(res.Body.String(), secret) {
			t.Fatal("private login material in diagnostic")
		}
	}
}

func TestBrokerWorkbenchScopeLogoutAndRestart(t *testing.T) {
	f, sign, operator := brokerFixture(t)
	sign(0)
	f.rejectBrokerLogin(t)
	sign(f.dir.AsOf.Unix())
	op, admin := f.login(t, "operator"), f.login(t, "admin")
	if f.request("POST", "/api/sample", op, "", nil).Code != 200 {
		t.Fatal("operator denied")
	}
	original := f.s.read()
	if f.request("POST", identityStart+"?provider=upstream-test-only", "", "", nil).Code != 400 {
		t.Fatal("browser supplied upstream")
	}
	f.dir.Generation++
	f.dir.AsOf = f.dir.AsOf.Add(20 * time.Second)
	f.dir.Broker.Bindings[operator].LogoutThrough = f.dir.AsOf.Unix()
	f.writeDirectory(t)
	if f.request("POST", "/api/sample", op, "", nil).Code != 401 || f.request("GET", "/api/session", op, "", nil).Code != 401 {
		t.Fatal("withdrawn operator still authorized")
	}
	if f.request("GET", "/api/audit/export", admin, "", nil).Code != 200 {
		t.Fatal("sibling admin lost audit grant")
	}
	f.rejectBrokerLogin(t)
	sign(f.dir.AsOf.Unix() + 1)
	fresh := f.login(t, "operator")
	if f.request("GET", "/api/session", fresh, "", nil).Code != 200 || f.s.read().sequence != original.sequence {
		t.Fatal("fresh sign-in or case isolation")
	}
	f.close(t)
	f.openBroker(t)
	for _, token := range []string{op, fresh, admin, f.tokens["admin"]} {
		if f.request("GET", "/api/session", token, "", nil).Code != 401 {
			t.Fatal("restart restored an old credential")
		}
	}
	sign(f.dir.AsOf.Unix())
	f.rejectBrokerLogin(t)
	sign(f.dir.AsOf.Unix() + 1)
	restarted := f.login(t, "operator")
	if f.request("POST", identityLogout, restarted, "", nil).Code != 204 || f.request("GET", "/api/session", restarted, "", nil).Code != 401 {
		t.Fatal("local logout failed")
	}
	if f.s.read().head != original.head {
		t.Fatal("broker state became a case write")
	}
}

func TestBrokerWorkbenchRecoveryAndDowngrade(t *testing.T) {
	f, _, operator := brokerFixture(t)
	op := f.login(t, "operator")
	if f.request("POST", "/api/sample", op, "", nil).Code != 200 {
		t.Fatal("sample not loaded")
	}
	f.close(t)
	backup := filepath.Join(f.root, "backup")
	first := mustRecover(t, f.args("backup", f.source, backup, ""))
	f.dir.Generation++
	f.dir.AsOf = f.dir.AsOf.Add(20 * time.Second)
	f.dir.Broker.Bindings[operator].LogoutThrough = f.dir.AsOf.Unix()
	f.writeDirectory(t)
	target := filepath.Join(f.root, "target")
	result := mustRecover(t, f.args("restore", backup, target, first.Digest))
	current := filepath.Join(f.root, "current")
	second := mustRecover(t, f.args("backup", target, current, ""))
	if result.DirectoryGeneration != f.dir.Generation || result.Head != first.Head || result.Sequence != first.Sequence ||
		result.RestoredDigest != second.Digest || result.RestoredDigest == first.Digest || result.SchedulerStarted {
		t.Fatal("backup did not preserve the current directory and original business state")
	}
	snapshot := loadRecoveryBytes(t, current, recoveryFile)
	for _, secret := range []string{op, evidence.HashBytes([]byte(op)), f.cfg.Issuer, "subject-operator", "persistent-", "upstream-test-only", "user-operator", "same@example.invalid", f.tokens["admin"]} {
		if bytes.Contains(snapshot, []byte(secret)) {
			t.Fatal("private account or login material in recovery image")
		}
	}

	decline := func() {
		t.Helper()
		if s, err := newSession(target, f.policy); err == nil {
			_ = s.close()
			t.Fatal("reinterpreted broker journal")
		}
		blocked := filepath.Join(f.root, "blocked")
		rejectRecovery(t, f.args("backup", target, blocked, ""), blocked)
		rejectRecovery(t, f.args("restore", current, blocked, second.Digest), blocked)
	}
	cfgPath := filepath.Join(filepath.Dir(f.policy), "identity.json")
	f.dir.Generation++
	f.dir.Broker.Bindings[operator].LogoutThrough--
	f.writeDirectory(t)
	decline() // A higher generation must not roll back this slot.
	f.dir.Broker.Bindings[operator].LogoutThrough++
	f.dir.Broker.Bindings[operator].ProviderID = "other-upstream"
	f.cfg.Broker[operator].ProviderID = "other-upstream"
	writeIdentity(t, cfgPath, f.cfg)
	f.writeDirectory(t)
	decline() // Internally consistent replacement still has another realm.
	direct, plain := f.cfg, f.dir
	direct.Schema, direct.Broker = identity.ConfigSchema, nil
	plain.Schema, plain.Broker = identity.DirectorySchema, nil
	writeIdentity(t, cfgPath, direct)
	writeIdentity(t, filepath.Join(filepath.Dir(f.policy), direct.Directory), plain)
	decline()
	f.cfg.Broker[operator].ProviderID = "upstream-test-only"
	f.dir.Broker.Bindings[operator].ProviderID = "upstream-test-only"
	writeIdentity(t, cfgPath, f.cfg)
	f.writeDirectory(t)
	s, err := newSession(target, f.policy)
	if err != nil {
		t.Fatal("current complete broker directory should reopen", err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
}
