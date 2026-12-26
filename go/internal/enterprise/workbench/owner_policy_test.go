package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func ownerPolicy(t *testing.T) (string, map[string]string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "local.json")
	args := []string{"--init-access", path, "--owner-demo", ownerDemoSubject}
	var out bytes.Buffer
	if err := Run(args, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var init struct {
		Expires time.Time         `json:"expires"`
		Tokens  map[string]string `json:"tokens"`
	}
	if json.Unmarshal(out.Bytes(), &init) != nil || len(init.Tokens) != 4 || !init.Expires.After(time.Now()) ||
		bytes.Contains(out.Bytes(), []byte("subject_ref")) {
		t.Fatal("unexpected bootstrap response")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"admin", "operator", "reviewer", "viewer"} {
		if key := init.Tokens[role]; len(key) < 26 || bytes.Contains(raw, []byte(key)) {
			t.Fatal("invalid credential boundary")
		}
	}
	out.Reset()
	if Run(args, &out, io.Discard) == nil || out.Len() != 0 {
		t.Fatal("overwrote the registered policy")
	}
	return path, init.Tokens
}

func TestOwnerPolicyOptInAndIdentity(t *testing.T) {
	file := filepath.Join(t.TempDir(), "invalid.json")
	for _, args := range [][]string{
		{"--owner-demo", ownerDemoSubject},
		{"--init-access", file, "--owner-demo", ""},
		{"--init-access", file, "--owner-demo", "agent-admin"},
		{"--init-access", file, "--owner-demo", ownerDemoSubject, "--region", "elsewhere"},
	} {
		var out bytes.Buffer
		if Run(args, &out, io.Discard) == nil || out.Len() != 0 {
			t.Fatal("unexpected demo initialization")
		}
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("invalid preset created a policy")
	}
	old, _ := makePolicy(t)
	data, err := os.ReadFile(old)
	if err != nil || bytes.Contains(data, []byte("owner_realm")) || bytes.Contains(data, []byte("subject_ref")) {
		t.Fatal("ordinary policy changed")
	}
	path, keys := ownerPolicy(t)
	if _, err := newSession("", path); err == nil {
		t.Fatal("ephemeral owner session")
	}
	s, err := newSession(t.TempDir(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	p := leasePolicy(t, path)
	v := p.Responsibilities[0]
	if !auditHash(p.OwnerRealm) || v.Dispatch == nil || v.recipient(false).SubjectRef == v.recipient(true).SubjectRef {
		t.Fatal("identity registration missing")
	}
	who := leasedActor(t, s, keys["operator"])
	prior := who.lease.subject
	if prior != v.Dispatch.SubjectRef || !s.access.current(who) {
		t.Fatal("wrong subject for local login")
	}
	for i := range p.Users {
		if p.Users[i].SubjectRef == prior {
			p.Users[i].SubjectRef = newOwnerRef()
		}
	}
	writeLeasePolicy(t, path, p)
	if s.access.current(who) || leasedActor(t, s, keys["operator"]).lease.subject == prior {
		t.Fatal("new principal inherited original lease")
	}
	for _, edit := range []func(*accessPolicy){
		func(p *accessPolicy) { p.OwnerRealm = "" },
		func(p *accessPolicy) { p.Scope.TenantID = "another" },
		func(p *accessPolicy) { p.Identity = "directory.json" },
		func(p *accessPolicy) { p.Users[1].SubjectRef = p.Users[0].SubjectRef },
		func(p *accessPolicy) { p.Users[1].SubjectRef = p.Users[0].Digest },
		func(p *accessPolicy) { p.Responsibilities[0].Dispatch.BindingID = "new-binding" },
		func(p *accessPolicy) {
			p.Responsibilities[0].Dispatch.Backup.SubjectRef = p.Responsibilities[0].Dispatch.SubjectRef
		},
		func(p *accessPolicy) { p.Responsibilities[0].Dispatch.Backup.Approval = p.Responsibilities[0].Approval },
		func(p *accessPolicy) {
			p.Responsibilities[0].Dispatch.Backup.From = p.Responsibilities[0].Dispatch.Backup.Until
		},
	} {
		candidate := leasePolicy(t, path)
		edit(&candidate)
		writeLeasePolicy(t, file, candidate)
		if _, err := readPolicy(file); err == nil {
			t.Fatal("accepted an ambiguous owner registration")
		}
	}
}

func ownerRestore(t *testing.T, source, path string, keys map[string]string) string {
	t.Helper()
	root := t.TempDir()
	f := recoveryFixture{root: root, source: source, policy: path, secret: filepath.Join(root, "admin.token")}
	if err := os.WriteFile(f.secret, []byte(keys["admin"]), 0600); err != nil {
		t.Fatal(err)
	}
	backup, target := filepath.Join(root, "backup"), filepath.Join(root, "clone")
	src := mustRecover(t, f.args("backup", source, backup, ""))
	raw := loadRecoveryBytes(t, backup, recoveryFile)
	for _, token := range keys {
		if bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(evidence.HashBytes([]byte(token)))) {
			t.Fatal("credentials persisted")
		}
	}
	dst := mustRecover(t, f.args("restore", backup, target, src.Digest))
	if dst.Head != src.Head || dst.Sequence != src.Sequence || dst.Digest != src.Digest || !auditHash(dst.RestoredDigest) || dst.RestoredDigest == src.Digest ||
		!bytes.Equal(raw, loadRecoveryBytes(t, backup, recoveryFile)) {
		t.Fatal("recovery lost the evidence chain or reused the source epoch")
	}
	return target
}

func TestOwnerEpochSurvivesRestartOnly(t *testing.T) {
	path, keys := ownerPolicy(t)
	dir := t.TempDir()
	s, err := newSession(dir, path)
	if err != nil {
		t.Fatal(err)
	}
	original := s.access.ownerEpoch()
	if !auditHash(original) {
		t.Fatal("missing epoch")
	}
	h := s.handler(localHost)
	if r := postedCheck(h, keys["operator"], "/api/checks", `{"action":"change"}`); r.Code != 200 {
		t.Fatal(r.Code)
	}
	if err = s.close(); err != nil {
		t.Fatal(err)
	}
	other, _ := ownerPolicy(t)
	old, _ := makePolicy(t)
	for _, wrong := range []string{other, old, ""} {
		if bad, e := newSession(dir, wrong); e == nil {
			_ = bad.close()
			t.Fatal("reopened without original policy realm")
		}
	}
	clone := ownerRestore(t, dir, path, keys)
	seen := map[string]bool{}
	for _, d := range []string{dir, clone, t.TempDir()} {
		next, e := newSession(d, path)
		if e != nil {
			t.Fatal(e)
		}
		epoch := next.access.ownerEpoch()
		if (d == dir) != (epoch == original) || seen[epoch] || !auditHash(epoch) {
			t.Fatal("instance boundary changed")
		}
		seen[epoch] = true
		if err = next.close(); err != nil {
			t.Fatal(err)
		}
	}
}
