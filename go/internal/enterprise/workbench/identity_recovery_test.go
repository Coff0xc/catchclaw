package workbench

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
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

func requireRecoveryError(t *testing.T, args []string, target string, expected error) {
	t.Helper()
	var out, diagnostics bytes.Buffer
	if err := RunRecovery(args, &out, &diagnostics); !errors.Is(err, expected) || out.Len() != 0 || diagnostics.Len() != 0 {
		t.Fatalf("expected %v, got %v", expected, err)
	}
	noRecoveryTarget(t, target)
}

func TestIdentityRecoveryPinsIndependentlyRetainedDirectory(t *testing.T) {
	f := newIdentityFixture(t)
	op := f.login(t, "operator")
	if res := f.request("POST", "/api/sample", op, "", nil); res.Code != 200 {
		t.Fatal("missing sample")
	}
	f.close(t)
	directory := filepath.Join(filepath.Dir(f.policy), f.cfg.Directory)
	config := filepath.Join(filepath.Dir(f.policy), "identity.json")
	status := func() identity.SyncResult {
		t.Helper()
		v, err := identity.DirectoryStatus(config, f.cfg.Scope)
		if err != nil || !evidence.IsHash(v.DirectoryDigest) || v.State == "expired" {
			t.Fatalf("directory status unavailable: %v", err)
		}
		return v
	}
	writeDirectory := func(raw []byte) {
		t.Helper()
		if err := os.WriteFile(directory, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := status()
	oldDirectory := loadRecoveryBytes(t, filepath.Dir(directory), filepath.Base(directory))
	source := loadRecoveryBytes(t, f.source, localJournalFile)
	backup, target := filepath.Join(f.root, "snapshot"), filepath.Join(f.root, "restored")
	saved := mustRecover(t, f.args("backup", f.source, backup, ""))
	rawBackup := loadRecoveryBytes(t, backup, recoveryFile)
	f.dir.Generation++
	f.writeDirectory(t)
	current := status()
	currentDirectory := loadRecoveryBytes(t, filepath.Dir(directory), filepath.Base(directory))
	if current.Generation != old.Generation+1 || current.DirectoryDigest == old.DirectoryDigest {
		t.Fatal("directory publisher did not advance the independent cursor")
	}
	inspect := f.args("inspect", backup, target, saved.Digest)
	restore := f.args("restore", backup, target, saved.Digest)
	pin := func(args []string, digest string) []string {
		return append(append([]string{}, args...), "--expect-directory", digest)
	}

	// Both old files are compatible in isolation. The independently retained
	// newer directory anchor must reject the historical authority pair.
	writeDirectory(oldDirectory)
	legacy := mustInspect(t, inspect)
	if legacy.DirectoryAnchorMatched || legacy.DirectoryGeneration != 0 {
		t.Fatal("legacy inspection claimed an independent directory pin")
	}
	noRecoveryTarget(t, target)
	requireRecoveryError(t, pin(inspect, current.DirectoryDigest), target, errRecoveryDirectory)
	requireRecoveryError(t, pin(restore, current.DirectoryDigest), target, errRecoveryDirectory)
	requireRecoveryError(t, pin(f.args("restore", filepath.Join(f.root, "unavailable-snapshot"), target, saved.Digest), current.DirectoryDigest), target, errRecoveryDirectory)
	writeDirectory(currentDirectory)
	requireRecoveryError(t, pin(inspect, old.DirectoryDigest), target, errRecoveryDirectory)

	// Formatting changes preserve the directory publisher's canonical digest.
	var document map[string]json.RawMessage
	if err := json.Unmarshal(currentDirectory, &document); err != nil {
		t.Fatal(err)
	}
	formatted, err := json.MarshalIndent(document, "", "  ")
	if err != nil || bytes.Equal(formatted, currentDirectory) {
		t.Fatal("missing alternative formatting")
	}
	writeDirectory(formatted)
	if status().DirectoryDigest != current.DirectoryDigest {
		t.Fatal("formatting changed the canonical publisher digest")
	}
	preview := mustInspect(t, pin(inspect, current.DirectoryDigest))
	if !preview.DirectoryAnchorMatched || preview.DirectoryGeneration != current.Generation {
		t.Fatal("inspection did not record the independently matched directory")
	}
	noRecoveryTarget(t, target)
	requireRecoveryError(t, append(restore, "--expect-preview", preview.Digest), target, errPreviewChanged)
	loaded := mustRecover(t, append(pin(restore, current.DirectoryDigest), "--expect-preview", preview.Digest))
	if !loaded.DirectoryAnchorMatched || loaded.DirectoryGeneration != current.Generation || loaded.Head != saved.Head ||
		loaded.Sequence != saved.Sequence || loaded.Digest != saved.Digest || !evidence.IsHash(loaded.RestoredDigest) {
		t.Fatal("matched restore altered the source journal or lost current directory authority")
	}
	s, err := newSession(target, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	if s.read().head != saved.Head || s.access.directory.Version().Digest != current.DirectoryDigest {
		t.Fatal("restored workspace did not pin the current directory")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(formatted, loadRecoveryBytes(t, filepath.Dir(directory), filepath.Base(directory))) {
		t.Fatal("recovery modified the authorized directory")
	}

	// A different valid projection with the same generation is insufficient.
	f.dir.AsOf = f.dir.AsOf.Add(time.Second)
	f.writeDirectory(t)
	other := status()
	if other.Generation != current.Generation || other.DirectoryDigest == current.DirectoryDigest {
		t.Fatal("fixture lacks an independent same-generation difference")
	}
	unpublished := filepath.Join(f.root, "unpublished")
	attempt := f.args("restore", backup, unpublished, saved.Digest)
	requireRecoveryError(t, pin(attempt, current.DirectoryDigest), unpublished, errRecoveryDirectory)

	// Knowledge of the current digest cannot confer administrator privileges.
	viewerFile := filepath.Join(f.root, "viewer.token")
	if err := os.WriteFile(viewerFile, []byte(f.tokens["viewer"]), 0600); err != nil {
		t.Fatal(err)
	}
	requireRecoveryError(t, flagRecovery(pin(attempt, other.DirectoryDigest), "--token-file", viewerFile), unpublished, errRecoveryAccess)
	policyBytes := loadRecoveryBytes(t, filepath.Dir(f.policy), filepath.Base(f.policy))
	policy := leasePolicy(t, f.policy)
	for i := range policy.Users {
		if policy.Users[i].Role == "admin" {
			policy.Users[i].Revoked = true
		}
	}
	writeLeasePolicy(t, f.policy, policy)
	requireRecoveryError(t, pin(attempt, other.DirectoryDigest), unpublished, errRecoveryAccess)
	if err := os.WriteFile(f.policy, policyBytes, 0600); err != nil {
		t.Fatal(err)
	}

	// Observe a directory change in the actual final publication guard,
	// after the temporary replay and after the unused target is made.
	at := time.Now().UTC()
	pinned := plannedAt(t, pin(f.args("inspect", backup, unpublished, saved.Digest), other.DirectoryDigest), at).Preview
	req, err := parseRecovery(append(pin(attempt, other.DirectoryDigest), "--expect-preview", pinned.Digest))
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	_, err = req.runWithClock(func() time.Time {
		if _, statErr := os.Lstat(unpublished); statErr == nil && !changed {
			f.dir.Generation++
			f.writeDirectory(t)
			changed = true
		}
		return at
	})
	if !changed || !errors.Is(err, errRecoveryAccess) {
		t.Fatalf("late directory change did not invalidate publication: %v", err)
	}
	noRecoveryTarget(t, unpublished)

	// Even an exact fresh directory digest cannot authorize a revoked admin.
	f.dir.Generation++
	for i := range f.dir.Users.Resources {
		if f.dir.Users.Resources[i].ID == "user-admin" {
			f.dir.Users.Resources[i].Active = false
		}
	}
	f.writeDirectory(t)
	revoked := status()
	requireRecoveryError(t, pin(f.args("inspect", backup, unpublished, saved.Digest), revoked.DirectoryDigest), unpublished, errRecoveryAccess)
	requireRecoveryError(t, pin(attempt, revoked.DirectoryDigest), unpublished, errRecoveryAccess)
	if !bytes.Equal(source, loadRecoveryBytes(t, f.source, localJournalFile)) || !bytes.Equal(rawBackup, loadRecoveryBytes(t, backup, recoveryFile)) {
		t.Fatal("recovery changed an authoritative source or backup")
	}
}

func TestRecoveryDirectoryPinRequiresIdentityAndSupportedMode(t *testing.T) {
	f := recoveryWorkspace(t)
	backup, target := filepath.Join(f.root, "snapshot"), filepath.Join(f.root, "unpublished")
	saved := mustRecover(t, f.args("backup", f.source, backup, ""))
	digest := evidence.HashBytes([]byte("independent-directory"))
	for _, action := range []string{"inspect", "restore"} {
		requireRecoveryError(t, append(f.args(action, backup, target, saved.Digest), "--expect-directory", digest), target, errRecoveryDirectory)
	}
	for _, args := range [][]string{
		append(f.args("backup", f.source, target, ""), "--expect-directory", digest),
		append(f.args("inspect", backup, target, saved.Digest), "--expect-directory", "invalid"),
		append(f.args("restore", backup, target, saved.Digest), "--expect-directory", " "+digest),
		append(f.args("restore", backup, target, saved.Digest), "--expect-directory", digest, "--expect-directory", digest),
	} {
		rejectRecovery(t, args, target)
	}
	legacy := mustRecover(t, f.args("restore", backup, target, saved.Digest))
	if legacy.DirectoryAnchorMatched || legacy.DirectoryGeneration != 0 || legacy.Digest != saved.Digest {
		t.Fatal("optional identity pin changed local-policy recovery")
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
