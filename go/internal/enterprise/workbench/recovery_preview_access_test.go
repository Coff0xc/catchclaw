package workbench

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestRecoveryPreviewRequiresFreshScopeSourceAndDestination(t *testing.T) {
	f := recoveryWorkspace(t)
	backup, other, root := filepath.Join(f.root, "snapshot"), filepath.Join(f.root, "other"), filepath.Join(f.root, "intended")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "restore")
	original := loadRecoveryBytes(t, f.source, localJournalFile)
	saved := mustRecover(t, f.args("backup", f.source, backup, ""))
	raw := loadRecoveryBytes(t, backup, recoveryFile)
	if same := mustRecover(t, f.args("backup", f.source, other, "")); same.Digest != saved.Digest {
		t.Fatal("non-identical backup fixture")
	}
	inspect := f.args("inspect", backup, target, saved.Digest)
	restore := f.args("restore", backup, target, saved.Digest)
	p := mustInspect(t, inspect)
	if p.Reconfirm != 0 || p.AuditPage != "none" || p.AuditPending != saved.Sequence || p != mustInspect(t, inspect) {
		t.Fatal("ordinary v1 policy changed or invented an owner or audit page")
	}
	bound := append(restore, "--expect-preview", p.Digest)
	reviewer := filepath.Join(root, "private")
	if err := os.WriteFile(reviewer, []byte(f.tokens["reviewer"]), 0600); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]string{
		inspect[:len(inspect)-2],
		flagRecovery(inspect, "--expect", evidence.HashBytes(nil)),
		flagRecovery(inspect, "--tenant", "other"),
		flagRecovery(inspect, "--region", "other"),
		flagRecovery(inspect, "--environment", "other"),
		flagRecovery(inspect, "--token-file", reviewer),
		flagRecovery(inspect, "--source", f.source),
		append(slices.Clone(inspect), "--expect-preview", p.Digest),
		append(slices.Clone(inspect), "--clock", "2020"),
		append(f.args("backup", f.source, target, ""), "--expect-preview", p.Digest),
		append(f.args("support-counts", f.source, target, ""), "--site", "totals", "--expect-preview", p.Digest),
		append(f.args("audit-page", f.source, target, saved.Digest), "--site", "vault", "--expect-preview", p.Digest),
		append(bound, "--expect-preview", p.Digest),
		flagRecovery(bound, "--expect-preview", "invalid"),
		flagRecovery(bound, "--expect-preview", saved.Digest),
		flagRecovery(bound, "--source", other),
		flagRecovery(bound, "--token-file", reviewer),
		append(f.args("restore", backup, target, ""), "--expect-preview", p.Digest),
	} {
		rejectRecovery(t, invalid, target)
	}
	wrong := filepath.Join(root, "different")
	rejectRecovery(t, flagRecovery(bound, "--target", wrong), wrong)
	noRecoveryTarget(t, target)
	if err := os.Rename(root, filepath.Join(f.root, "previous")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, bound, target)
	still := mustInspect(t, inspect)
	if still.Digest == p.Digest {
		t.Fatal("a replacement destination reused an earlier comparison")
	}
	bad := malformedSnapshot(t, raw, saved.Scope, dispatchEvents, func(b *recoveryBlock) { b.rows = b.rows[:1] })
	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, recoveryFile), bad, 0600); err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, f.args("inspect", broken, target, evidence.HashBytes(bad)), target)
	if !bytes.Equal(original, loadRecoveryBytes(t, f.source, localJournalFile)) ||
		!bytes.Equal(raw, loadRecoveryBytes(t, backup, recoveryFile)) {
		t.Fatal("preview changed the live database or backup")
	}
	// Omitting the comparison remains an independently authorized restore.
	if ordinary := mustRecover(t, restore); ordinary.Head != saved.Head || ordinary.Digest != saved.Digest || ordinary.RestoredDigest != "" {
		t.Fatal("ordinary same-scope restore changed")
	}
	rejectRecovery(t, inspect, "")
}

func TestRecoveryPreviewCurrentPolicyAtPublication(t *testing.T) {
	f := recoveryWorkspace(t)
	backup, target := filepath.Join(f.root, "snapshot"), filepath.Join(f.root, "new")
	saved := mustRecover(t, f.args("backup", f.source, backup, ""))
	inspect := f.args("inspect", backup, target, saved.Digest)
	restore := f.args("restore", backup, target, saved.Digest)
	p := mustInspect(t, inspect)
	alterRecoveryPolicy(t, f, func(policy *accessPolicy) {
		for i, u := range policy.Users {
			if u.Role == "operator" {
				policy.Users[i].Revoked = true
			}
		}
	})
	rejectRecovery(t, append(restore, "--expect-preview", p.Digest), target)
	q := mustInspect(t, inspect)
	if q.Digest == p.Digest {
		t.Fatal("changed authorization reused preview")
	}
	args := append(restore, "--expect-preview", q.Digest)
	req, err := parseRecovery(args)
	if err != nil {
		t.Fatal(err)
	}
	withdrawn := false
	_, err = req.runWithClock(func() time.Time {
		if _, e := os.Lstat(target); e == nil && !withdrawn {
			alterRecoveryPolicy(t, f, func(policy *accessPolicy) {
				for i, u := range policy.Users {
					if u.Role == "admin" {
						policy.Users[i].Revoked = true
					}
				}
			})
			withdrawn = true
		}
		return time.Now()
	})
	if !withdrawn || !errors.Is(err, errRecoveryAccess) {
		t.Fatalf("missed withdrawal at publication: %v", err)
	}
	noRecoveryTarget(t, target)
	rejectRecovery(t, inspect, target)
	rejectRecovery(t, args, target)
	rejectRecovery(t, restore, target)
}

func TestRecoveryPreviewPinsDirectoryAndResidency(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		f := newIdentityFixture(t)
		f.close(t)
		backup, target := filepath.Join(f.root, "snapshot"), filepath.Join(f.root, "new")
		saved := mustRecover(t, f.args("backup", f.source, backup, ""))
		inspect := f.args("inspect", backup, target, saved.Digest)
		restore := f.args("restore", backup, target, saved.Digest)
		prior := mustInspect(t, inspect)
		f.dir.Generation++
		f.dir.Users.Resources[1].Active = false
		f.writeDirectory(t)
		rejectRecovery(t, append(restore, "--expect-preview", prior.Digest), target)
		current := mustInspect(t, inspect)
		if current.Digest == prior.Digest {
			t.Fatal("directory change ignored")
		}
		result := mustRecover(t, append(restore, "--expect-preview", current.Digest))
		if result.DirectoryGeneration != 2 || !evidence.IsHash(result.RestoredDigest) || saved.Head != result.Head {
			t.Fatal("lost directory floor")
		}
		f.dir.Generation--
		f.dir.Users.Resources[1].Active = true
		f.writeDirectory(t)
		if s, err := newSession(target, f.policy); err == nil {
			_ = s.close()
			t.Fatal("restored directory regressed")
		}
	})
	t.Run("residency", func(t *testing.T) {
		f := recoveryWorkspace(t)
		policy := exampleDesignation(t, f)
		setDesignation(t, f, policy)
		local, remote := policy.Sites[0].Directory, policy.Sites[1].Directory
		backup, target := filepath.Join(local, "snapshot"), filepath.Join(local, "new")
		saved := mustRecover(t, residencyArgs(f, "backup", f.source, backup, "", "vault"))
		inspect := residencyArgs(f, "inspect", backup, target, saved.Digest, "vault")
		restore := residencyArgs(f, "restore", backup, target, saved.Digest, "vault")
		p := mustInspect(t, inspect)
		rejectRecovery(t, f.args("inspect", backup, target, saved.Digest), target)
		denied := filepath.Join(remote, "details")
		rejectRecovery(t, residencyArgs(f, "inspect", backup, denied, saved.Digest, "totals"), denied)
		policy.Grants[1].ExpiresAt = policy.Grants[1].ExpiresAt.Add(time.Minute)
		setDesignation(t, f, policy)
		rejectRecovery(t, append(restore, "--expect-preview", p.Digest), target)
		q := mustInspect(t, inspect)
		if q.Digest == p.Digest {
			t.Fatal("designation change ignored")
		}
		result := mustRecover(t, append(restore, "--expect-preview", q.Digest))
		if result != mustRecover(t, residencyArgs(f, "restore", backup, filepath.Join(local, "ordinary"), saved.Digest, "vault")) {
			t.Fatal("optional comparison altered the ordinary restore report")
		}
		output := runProjection(t, residencyArgs(f, "support-counts", target, filepath.Join(remote, "counts"), "", "totals"))
		if !bytes.Equal(output, append(auditBytes(t, supportProjection(result)), '\n')) {
			t.Fatal("expanded cross-region counts")
		}
	})
}

func TestRecoveryPreviewScopeWithoutChecks(t *testing.T) {
	f := recoveryWorkspace(t)
	alterRecoveryPolicy(t, f, func(p *accessPolicy) { p.Scope.TenantID = "demo-eu" })
	other := t.TempDir()
	s, err := newSession(other, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	backup, target := filepath.Join(f.root, "saved"), filepath.Join(f.root, "new")
	r := mustRecover(t, flagRecovery(f.args("backup", other, backup, ""), "--tenant", "demo-eu"))
	p := mustInspect(t, flagRecovery(f.args("inspect", backup, target, r.Digest), "--tenant", "demo-eu"))
	if p.Periodic != "not_configured" || p.Tasks != 0 || p.Reconfirm != 0 || p.Reassign != 0 ||
		p.AuditPending != 0 || p.CurrentReceipt != "none" || p.PendingEvidence != 0 || p.Overdue != 0 {
		t.Fatal("invented work in a scope without dispatch")
	}
	noRecoveryTarget(t, target)
}
