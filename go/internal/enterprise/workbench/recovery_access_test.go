package workbench

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func rejectRecovery(t *testing.T, args []string, target string) {
	t.Helper()
	var out, diag bytes.Buffer
	err := RunRecovery(args, &out, &diag)
	if err == nil || out.Len() != 0 || diag.Len() != 0 || strings.Contains(err.Error(), "forbidden-value") {
		t.Fatalf("accepted unsafe recovery or disclosed input: %v", err)
	}
	if target != "" {
		if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("left an unverified publication")
		}
		entries, err := os.ReadDir(filepath.Dir(target))
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range entries {
			if strings.HasPrefix(d.Name(), ".catchclaw-recovery-") {
				t.Fatal("staging directory retained")
			}
		}
	}
}

func flagRecovery(args []string, flag, value string) []string {
	next := slices.Clone(args)
	next[slices.Index(args, flag)+1] = value
	return next
}

func alterRecoveryPolicy(t *testing.T, f recoveryFixture, edit func(*accessPolicy)) {
	t.Helper()
	p, err := readPolicy(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	edit(&p)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.policy, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryRequiresScopeAdminExpectedDigestAndLivePolicy(t *testing.T) {
	f := recoveryWorkspace(t)
	backup, target := filepath.Join(f.root, "backup"), filepath.Join(f.root, "new")
	result := mustRecover(t, f.args("backup", f.source, backup, ""))
	args := f.args("restore", backup, target, result.Digest)
	var help bytes.Buffer
	if err := RunRecovery([]string{"--help"}, io.Discard, &help); err != nil || !strings.Contains(help.String(), "--expect") {
		t.Fatal("missing help")
	}
	for _, invalid := range [][]string{
		{}, {"unknown"}, {recoveryWorker}, args[:len(args)-2],
		append(slices.Clone(args), "--tenant", "example-enterprise"),
		append(slices.Clone(args), "--token", "forbidden-value"),
		flagRecovery(args, "--expect", evidence.HashBytes(nil)),
		flagRecovery(args, "--expect", "none"),
		flagRecovery(args, "--tenant", "another-tenant"),
		flagRecovery(args, "--region", "another-region"),
		flagRecovery(args, "--environment", "another-environment"),
		flagRecovery(args, "--access", filepath.Join(f.root, "missing")),
		flagRecovery(args, "--token-file", f.policy),
		f.args("backup", f.source, target, result.Digest),
	} {
		rejectRecovery(t, invalid, target)
	}
	for _, role := range []string{"viewer", "operator", "reviewer"} {
		secret := filepath.Join(f.root, role)
		if err := os.WriteFile(secret, []byte(f.tokens[role]), 0600); err != nil {
			t.Fatal(err)
		}
		rejectRecovery(t, flagRecovery(args, "--token-file", secret), target)
		rejectRecovery(t, flagRecovery(f.args("backup", f.source, target, ""), "--token-file", secret), target)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(f.secret, 0644); err != nil {
			t.Fatal(err)
		}
		rejectRecovery(t, args, target)
		if err := os.Chmod(f.secret, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, which := range []string{"tenant", "region", "environment"} {
		field := "--" + which
		alterRecoveryPolicy(t, f, func(p *accessPolicy) {
			switch which {
			case "tenant":
				p.Scope.TenantID = "other"
			case "region":
				p.Scope.Region = "other"
			case "environment":
				p.Scope.Environment = "other"
			}
		})
		// A valid admin in another scope cannot use a matching CLI scope to
		// migrate either the backup or the source.
		rejectRecovery(t, flagRecovery(args, field, "other"), target)
		rejectRecovery(t, flagRecovery(f.args("backup", f.source, target, ""), field, "other"), target)
		alterRecoveryPolicy(t, f, func(p *accessPolicy) { p.Scope = result.Scope })
	}
	req, err := parseRecovery(args)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := req.authorize()
	if err != nil {
		t.Fatal(err)
	}
	alterRecoveryPolicy(t, f, func(p *accessPolicy) {
		for i := range p.Users {
			if p.Users[i].Role == "admin" {
				p.Users[i].Revoked = true
			}
		}
	})
	rejectRecovery(t, args, target)
	rejectRecovery(t, f.args("backup", f.source, target, ""), target)
	if guard.current() || !errors.Is(publishRecovery(backup, target, recoveryFile, guard), errRecoveryAccess) {
		t.Fatal("revoked at publication")
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published after revocation")
	}
	alterRecoveryPolicy(t, f, func(p *accessPolicy) {
		for i := range p.Users {
			if p.Users[i].Role == "admin" {
				p.Users[i].Revoked = false
				p.Users[i].Expires = time.Now().Add(-time.Hour)
			}
		}
	})
	rejectRecovery(t, args, target)
}

func TestRecoveryRequiresClosedSourceAndSeparateNewTarget(t *testing.T) {
	f := recoveryWorkspace(t)
	target := filepath.Join(f.root, "new")
	args := f.args("backup", f.source, target, "")
	active, err := newSession(f.source, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, args, target)
	if err := active.close(); err != nil {
		t.Fatal(err)
	}
	// Even another read-only opener is incompatible with the offline drill.
	db, err := bolt.Open(filepath.Join(f.source, localJournalFile), 0600, &bolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, args, target)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	original := loadRecoveryBytes(t, f.source, localJournalFile)
	rejectRecovery(t, flagRecovery(args, "--target", f.source), "")
	rejectRecovery(t, flagRecovery(args, "--target", filepath.Join(f.source, "child")), "")
	rejectRecovery(t, flagRecovery(args, "--target", t.TempDir()), "")
	existing := filepath.Join(f.root, "prior")
	if err := os.WriteFile(existing, []byte("prior"), 0600); err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, flagRecovery(args, "--target", existing), "")
	if !bytes.Equal(loadRecoveryBytes(t, f.root, "prior"), []byte("prior")) {
		t.Fatal("replaced existing file")
	}
	link := filepath.Join(f.root, "alias")
	if os.Symlink(f.source, link) == nil {
		rejectRecovery(t, flagRecovery(args, "--source", link), target)
	}
	if err := os.WriteFile(filepath.Join(f.source, "extra"), []byte("no"), 0600); err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, args, target)
	if !bytes.Equal(original, loadRecoveryBytes(t, f.source, localJournalFile)) {
		t.Fatal("source changed")
	}
	unscoped := t.TempDir()
	s, err := newSession(unscoped, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, flagRecovery(args, "--source", unscoped), target)
}

func TestRecoveryRefusesRunningOrRevokedSchedule(t *testing.T) {
	for _, action := range []string{"enable", "revoke"} {
		t.Run(action, func(t *testing.T) {
			f := recoveryWorkspace(t)
			s, err := newSession(f.source, f.policy)
			if err != nil {
				t.Fatal(err)
			}
			cmd := `{"action":"` + action + `","reason":"test-constraint"}`
			res := postedCheck(s.handler(localHost), f.tokens["admin"], "/api/checks", cmd)
			if err := s.close(); err != nil {
				t.Fatal(err)
			}
			if res.Code != 200 {
				t.Fatalf("fixture check %d %.100s", res.Code, res.Body.String())
			}
			if !s.checkState.Enabled && s.checkState.Authorized {
				t.Fatal("fixture did not change dispatch authorization")
			}
			before := loadRecoveryBytes(t, f.source, localJournalFile)
			target := filepath.Join(f.root, "new")
			rejectRecovery(t, f.args("backup", f.source, target, ""), target)
			if !bytes.Equal(before, loadRecoveryBytes(t, f.source, localJournalFile)) {
				t.Fatal("refusal changed schedule or workspace")
			}
		})
	}
}

func TestRecoveryPipeEndpointAlsoRequiresAdminScope(t *testing.T) {
	f := recoveryWorkspace(t)
	req, err := parseRecovery(f.args("backup", f.source, filepath.Join(f.root, "unused"), ""))
	if err != nil {
		t.Fatal(err)
	}
	input := req.recoverySource
	input.Scope.Region = "other"
	if data, err := isolatedSnapshot(input); err == nil || len(data) != 0 {
		t.Fatal("private worker returned another region")
	}
	if err := os.WriteFile(f.secret, []byte(f.tokens["operator"]), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := isolatedSnapshot(req.recoverySource); err == nil || len(data) != 0 {
		t.Fatal("private worker returned data without a live admin")
	}
	t.Setenv("CATCHCLAW_RECOVERY_READER", "v1")
	if err := runRecoveryReader(strings.NewReader("{}"), io.Discard); err == nil {
		t.Fatal("accepted a non-pipe endpoint")
	}
}
