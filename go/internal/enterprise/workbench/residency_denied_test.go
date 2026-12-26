package workbench

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/residency"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestResidencyRequiresIndependentPolicyAndAdmin(t *testing.T) {
	f := recoveryWorkspace(t)
	p := exampleDesignation(t, f)
	local, remote := p.Sites[0].Directory, p.Sites[1].Directory
	target := filepath.Join(remote, "export")
	support := residencyArgs(f, "support-counts", f.source, target, "", "totals")
	rejectRecovery(t, support, target)
	raw := auditBytes(t, p)
	path := f.policy + designationSuffix
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, support, target)
	rejectRecovery(t, f.args("backup", f.source, target, ""), target)
	t.Setenv(designationPin, evidence.HashBytes([]byte("a separate, outdated pin")))
	rejectRecovery(t, support, target)
	t.Setenv(designationPin, evidence.HashBytes(raw))
	dummy := evidence.HashBytes([]byte("unapproved"))
	for _, args := range [][]string{
		f.args("support-counts", f.source, target, ""),
		f.args("backup", f.source, target, ""),
		residencyArgs(f, "backup", f.source, target, "", "totals"),
		residencyArgs(f, "restore", f.source, target, dummy, "totals"),
		residencyArgs(f, "audit-page", f.source, target, dummy, "totals"),
		residencyArgs(f, "support-trace", f.source, target, "", "totals"),
		residencyArgs(f, "original", f.source, target, "", "totals"),
		residencyArgs(f, "support-counts", f.source, target, "", "vault"),
		residencyArgs(f, "support-counts", f.source, target, "", "missing"),
		flagRecovery(support, "--region", "us-demo"),
		flagRecovery(support, "--tenant", "other"),
		flagRecovery(support, "--environment", "other"),
		append(f.args("support-counts", f.source, target, ""), "--site", "totals", "--site", "totals"),
		append(f.args("support-counts", f.source, target, ""), "--site", "totals", "--at", "2026-01-01T00:00:00Z"),
	} {
		rejectRecovery(t, args, target)
	}
	for _, role := range []string{"viewer", "operator", "reviewer"} {
		token := filepath.Join(f.root, role+".token")
		if err := os.WriteFile(token, []byte(f.tokens[role]), 0o600); err != nil {
			t.Fatal(err)
		}
		rejectRecovery(t, flagRecovery(support, "--token-file", token), target)
	}
	wrongParent := filepath.Join(local, "misdirected")
	rejectRecovery(t, flagRecovery(support, "--target", wrongParent), wrongParent)
	audit := residencyArgs(f, "audit-page", f.source, wrongParent, dummy, "vault")
	rejectRecovery(t, audit, wrongParent) // No outstanding page.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, support, target)
	rejectRecovery(t, f.args("backup", f.source, wrongParent, ""), wrongParent)
	setDesignation(t, f, p)
	alterRecoveryPolicy(t, f, func(policy *accessPolicy) {
		for i, user := range policy.Users {
			if user.Role == "admin" {
				policy.Users[i].Revoked = true
			}
		}
	})
	rejectRecovery(t, support, target)
	rejectRecovery(t, residencyArgs(f, "backup", f.source, wrongParent, "", "vault"), wrongParent)
}

func TestResidencyRevalidatesOperatorDesignation(t *testing.T) {
	f := recoveryWorkspace(t)
	p := exampleDesignation(t, f)
	remote := p.Sites[1].Directory
	target := filepath.Join(remote, "export")
	args := residencyArgs(f, "support-counts", f.source, target, "", "totals")
	setDesignation(t, f, p)
	req, err := parseRecovery(args)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := req.authorize()
	if err != nil {
		t.Fatal(err)
	}
	guard.designation, err = req.designation()
	if err != nil || !guard.current() {
		t.Fatal("missing initial designation", err)
	}
	// A matching new operator pin can authorize a new request, never the
	// checked in-flight request whose designation has since changed.
	p.Sites[1].Region = "ap-demo"
	p.Grants[3].DestinationRegion = "ap-demo"
	setDesignation(t, f, p)
	if guard.current() || !errors.Is(guard.publishProjection(recoveryReport{}), residency.ErrDenied) {
		t.Fatal("old operator grant still published")
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale publication")
	}
	guard.designation, err = req.designation()
	if err != nil || !guard.current() {
		t.Fatal("updated designation refused", err)
	}
	if err := os.Rename(remote, filepath.Join(f.root, "previous-root")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(remote, 0o700); err != nil {
		t.Fatal(err)
	}
	if guard.current() {
		t.Fatal("replacement directory inherited an earlier authorization")
	}

	p.Grants[3].ExpiresAt = time.Now().UTC().Add(-time.Minute)
	setDesignation(t, f, p)
	rejectRecovery(t, args, target)
	p.Grants[3].ExpiresAt = time.Now().UTC().Add(time.Hour)
	p.Grants = append(p.Grants, p.Grants[3])
	setDesignation(t, f, p)
	rejectRecovery(t, args, target)
	p.Grants = p.Grants[:4]
	p.Sites[1].Directory = f.root
	setDesignation(t, f, p)
	rejectRecovery(t, args, target)
	p.Sites[1].Directory = remote
	setDesignation(t, f, p)
	bad := append(auditBytes(t, p), '}')
	if err := os.WriteFile(f.policy+designationSuffix, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(designationPin, evidence.HashBytes(bad))
	rejectRecovery(t, args, target)
	setDesignation(t, f, p)
	first := runProjection(t, args)
	rejectRecovery(t, args, "")
	assertProjectionFile(t, target, "support-counts.json", first)
}

func TestResidencyRefusesDamagedSources(t *testing.T) {
	f := recoveryWorkspace(t)
	p := exampleDesignation(t, f)
	setDesignation(t, f, p)
	local, remote := p.Sites[0].Directory, p.Sites[1].Directory
	snapshot := filepath.Join(local, "snapshot")
	saved := mustRecover(t, residencyArgs(f, "backup", f.source, snapshot, "", "vault"))
	raw := loadRecoveryBytes(t, snapshot, recoveryFile)
	raw[0] ^= 1
	if err := os.WriteFile(filepath.Join(snapshot, recoveryFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(local, "restored")
	for _, digest := range []string{saved.Digest, evidence.HashBytes(raw)} {
		rejectRecovery(t, residencyArgs(f, "restore", snapshot, target, digest, "vault"), target)
	}
	before := loadRecoveryBytes(t, f.source, localJournalFile)
	damaged := bytes.Clone(before)
	damaged[16] ^= 1
	if err := os.WriteFile(filepath.Join(f.source, localJournalFile), damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	target = filepath.Join(remote, "counts")
	rejectRecovery(t, residencyArgs(f, "support-counts", f.source, target, "", "totals"), target)
	if !bytes.Equal(damaged, loadRecoveryBytes(t, f.source, localJournalFile)) {
		t.Fatal("unexpected repair of source")
	}
}

func TestResidencyFrozenAuditOnly(t *testing.T) {
	f := recoveryWorkspace(t)
	p := exampleDesignation(t, f)
	setDesignation(t, f, p)
	audit := auditFixture{dir: f.source, policy: f.policy, tokens: f.tokens}
	audit.open(t)
	closeAudit := func() {
		t.Helper()
		if err := audit.s.close(); err != nil {
			t.Fatal(err)
		}
		audit.s = nil
	}
	first := audit.call(t, "page", audit.status(t).Revision, nil, 200)
	pending := audit.status(t)
	closeAudit()
	target := filepath.Join(p.Sites[0].Directory, "audit")
	args := residencyArgs(f, "audit-page", f.source, target, pending.BatchID, "vault")
	rejectRecovery(t, flagRecovery(args, "--expect", evidence.HashBytes([]byte("another-page"))), target)
	audit.open(t)
	audit.call(t, "failed", pending.Revision, nil, 200)
	closeAudit()
	rejectRecovery(t, args, target)
	audit.open(t)
	retry := audit.call(t, "page", audit.status(t).Revision, nil, 200)
	if !bytes.Equal(retry, first) {
		t.Fatal("retry diverged")
	}
	closeAudit()
	runProjection(t, args)
	assertProjectionFile(t, target, "audit-page.json", first)
	audit.open(t)
	ack, err := AuditReceipt(first)
	if err != nil {
		t.Fatal(err)
	}
	audit.call(t, "receipt", audit.status(t).Revision, ack, 200)
	closeAudit()
	next := filepath.Join(p.Sites[0].Directory, "stale")
	rejectRecovery(t, flagRecovery(args, "--target", next), next)
}
