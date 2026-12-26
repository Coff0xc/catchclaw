package workbench

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestIdentityWorkspaceCannotDowngradeOnRestartOrRecovery(t *testing.T) {
	f := newIdentityFixture(t)
	op := f.login(t, "operator")
	if res := f.request("POST", "/api/sample", op, "", nil); res.Code != 200 {
		t.Fatal("missing sample")
	}
	w := f.s.read()
	f.close(t)
	backup, restored := filepath.Join(f.root, "snapshot"), filepath.Join(f.root, "restored")
	result := mustRecover(t, f.args("backup", f.source, backup, ""))
	snap := loadRecoveryBytes(t, backup, recoveryFile)
	for _, secret := range []string{op, evidence.HashBytes([]byte(op)), f.cfg.Issuer, "subject-operator", "user-operator", "identity.json", "provider-token", f.tokens["admin"]} {
		if bytes.Contains(snap, []byte(secret)) {
			t.Fatal("workspace contains identity or credential material")
		}
	}
	mustRecover(t, f.args("restore", backup, restored, result.Digest))
	for _, path := range []string{restored, f.source} {
		s, err := newSession(path, f.policy)
		if err != nil {
			t.Fatal(err)
		}
		h := s.handler(localHost)
		if s.read().head != w.head || s.read().sequence != w.sequence ||
			protectedRequest(h, op, "GET", "/api/session", "").Code != 401 ||
			protectedRequest(h, f.tokens["admin"], "GET", "/api/session", "").Code != 401 {
			t.Error("restore changed evidence or revived credentials")
		}
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
	}
	deny := func() {
		t.Helper()
		if s, err := newSession(f.source, f.policy); err == nil {
			_ = s.close()
			t.Fatal("workspace accepted a different authority")
		}
		invalid := filepath.Join(f.root, "unauthorized")
		rejectRecovery(t, f.args("backup", f.source, invalid, ""), invalid)
		rejectRecovery(t, f.args("restore", backup, invalid, result.Digest), invalid)
	}
	p := leasePolicy(t, f.policy)
	p.Identity = ""
	writeLeasePolicy(t, f.policy, p)
	deny()
	p.Identity = "identity.json"
	writeLeasePolicy(t, f.policy, p)
	cfg := f.cfg
	cfg.ClientID = "other-workspace"
	cfgPath := filepath.Join(filepath.Dir(f.policy), p.Identity)
	writeIdentity(t, cfgPath, cfg)
	deny()
	writeIdentity(t, cfgPath, f.cfg)
	f.dir.Generation++
	f.dir.Users.Resources[0].Active = false
	f.writeDirectory(t)
	invalid := filepath.Join(f.root, "revoked")
	rejectRecovery(t, f.args("backup", f.source, invalid, ""), invalid)
	rejectRecovery(t, f.args("restore", backup, invalid, result.Digest), invalid)
}

func TestIdentityRecoveryRejectsDirectoryChangeDuringPublication(t *testing.T) {
	f := newIdentityFixture(t)
	f.close(t)
	guard, err := (recoverySource{Source: f.source, Access: f.policy, TokenFile: f.secret, Scope: boundary(f.cfg.Scope)}).authorize()
	if err != nil || !guard.current() {
		t.Fatal("missing live recovery access")
	}
	f.dir.Generation++
	f.writeDirectory(t)
	if guard.current() {
		t.Fatal("new directory must be checked in a new recovery run")
	}
}

func TestIdentityWorkspaceCannotReinterpretLocalJournal(t *testing.T) {
	f := newIdentityFixture(t)
	f.close(t)
	p := leasePolicy(t, f.policy)
	p.Identity = ""
	writeLeasePolicy(t, f.policy, p)
	local := filepath.Join(f.root, "local")
	s, err := newSession(local, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	p.Identity = "identity.json"
	writeLeasePolicy(t, f.policy, p)
	if s, err := newSession(local, f.policy); err == nil {
		_ = s.close()
		t.Fatal("adopted a journal created with another trust model")
	}
}
func TestIdentityDeniedReadPinsDirectoryAcrossRestart(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		f := newIdentityFixture(t)
		token := f.login(t, "operator")
		if !conflict {
			f.dir.Generation++
		}
		f.dir.Users.Resources[1].Active = false
		f.writeDirectory(t)
		if f.request("GET", "/api/session", token, "", nil).Code != 401 {
			t.Fatal("revocation ignored")
		}
		if f.s.read().sequence != 0 {
			t.Fatal("a directory read created a case event")
		}
		f.close(t)
		f.dir.Users.Resources[1].Active = true
		f.dir.Generation = 1
		f.writeDirectory(t)
		if s, err := newSession(f.source, f.policy); err == nil {
			_ = s.close()
			t.Fatal("restored older authority after revocation or same-generation conflict")
		}
		destination := filepath.Join(f.root, "old")
		rejectRecovery(t, f.args("backup", f.source, destination, ""), destination)
		f.dir.Generation = 3
		f.writeDirectory(t)
		s, err := newSession(f.source, f.policy)
		if err != nil {
			t.Fatal("current complete directory must allow a restart")
		}
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
	}
}
