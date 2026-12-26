package workbench

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestTenantProtectedAudit(t *testing.T) {
	f := newIdentityFixture(t)
	admin := f.login(t, "admin")
	if r := f.request("POST", "/api/sample", admin, "", nil); r.Code != 200 {
		t.Fatalf("seed: %d", r.Code)
	}
	res := f.request("GET", "/api/audit/export", admin, "", nil)
	var status auditStatus
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &status) != nil || status.State != "ready" || status.HighWater != 1 {
		t.Fatalf("scoped identity administrator could not start the audit handover, HTTP %d", res.Code)
	}
}

// Directory changes observed during offline recovery must survive even a
// restart before the first protected HTTP request reaches the new replica.
func TestTenantRecoveryPinsCurrentDirectory(t *testing.T) {
	f := newIdentityFixture(t)
	operator := f.login(t, "operator")
	if res := f.request("POST", "/api/sample", operator, "", nil); res.Code != 200 {
		t.Fatal("failed to seed the original workspace")
	}
	f.close(t)
	backup, target := filepath.Join(f.root, "before"), filepath.Join(f.root, "after")
	first := mustRecover(t, f.args("backup", f.source, backup, ""))
	old := loadRecoveryBytes(t, backup, recoveryFile)
	f.dir.Generation++
	f.dir.Users.Resources[1].Active = false
	f.writeDirectory(t)
	restored := mustRecover(t, f.args("restore", backup, target, first.Digest))
	if restored.Head != first.Head || restored.Sequence != first.Sequence || restored.SchedulerStarted || restored.Originals == 0 ||
		first.DirectoryGeneration != 1 || restored.DirectoryGeneration != 2 || restored.Digest != first.Digest ||
		!evidence.IsHash(restored.RestoredDigest) || restored.RestoredDigest == first.Digest ||
		!bytes.Equal(loadRecoveryBytes(t, backup, recoveryFile), old) {
		t.Fatal("recovery rewrote its source or business state")
	}
	before := loadRecoveryBytes(t, f.source, localJournalFile)
	advanced := filepath.Join(f.root, "updated-backup")
	next := mustRecover(t, f.args("backup", f.source, advanced, ""))
	recheck := mustRecover(t, f.args("backup", target, filepath.Join(f.root, "checked"), ""))
	if next != recheck || next.Digest != restored.RestoredDigest || next.Bytes != restored.RestoredBytes ||
		next.Digest != evidence.HashBytes(loadRecoveryBytes(t, advanced, recoveryFile)) ||
		!bytes.Equal(before, loadRecoveryBytes(t, f.source, localJournalFile)) {
		t.Fatal("advancing only the directory floor changed the source or produced inconsistent snapshots")
	}
	f.dir.Generation--
	f.dir.Users.Resources[1].Active = true
	f.writeDirectory(t)
	if s, err := newSession(target, f.policy); err == nil {
		_ = s.close()
		t.Fatal("restored workspace accepted the pre-revocation grant before its first request")
	}
	rejectRecovery(t, f.args("backup", target, filepath.Join(f.root, "regressed"), ""), filepath.Join(f.root, "regressed"))
	rejectRecovery(t, f.args("restore", advanced, filepath.Join(f.root, "stale"), next.Digest), filepath.Join(f.root, "stale"))
	f.dir.Generation++
	f.dir.Users.Resources[1].Active = false
	f.writeDirectory(t)
	s, err := newSession(target, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	if s.access.directory.Version().Generation != 2 || len(s.access.assignees()) != 1 {
		t.Error("wrong restored grant")
	}
	f.s = s
	cfg := filepath.Join(filepath.Dir(f.policy), leasePolicy(t, f.policy).Identity)
	s.access.directory, err = identity.OpenWithRoots(cfg, f.cfg.Scope, f.roots)
	if err != nil {
		t.Fatal(err)
	}
	tenantDenied(t, f.request("GET", "/api/reports/r1", operator, "", nil))
	f.account("operator")
	start, callback := f.begin(t)
	if f.request("GET", callback, "", "", nil).Code != 200 ||
		f.request("POST", identityFinish, "", start.Proof, nil).Code != 403 {
		t.Fatal("restoration renewed a withdrawn operator")
	}
	admin := f.login(t, "admin")
	if res := f.request("GET", "/api/reports/r1", admin, "", nil); res.Code != 200 {
		t.Fatal("active administrator could not review the restored report")
	}
}

// The ordinary row digests and overall backup digest are internally
// consistent, but an acknowledgement without a pending page is impossible.
func TestTenantRecoveryRejectsInvalidAuditCursor(t *testing.T) {
	f := recoveryWorkspace(t)
	s, err := newSession(f.source, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	admin := leasedActor(t, s, f.tokens["admin"])
	s.mu.Lock()
	err = s.commit(s.current, logChange(admin, auditAcknowledged, "", evidence.HashBytes([]byte("orphan"))))
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	var data []byte
	err = s.db.View(func(tx *bolt.Tx) error {
		var err error
		data, err = encodeSnapshot(tx)
		return err
	})
	closeErr := s.close()
	if err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	backup := filepath.Join(f.root, "corrupt")
	if err := os.Mkdir(backup, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, recoveryFile), data, 0600); err != nil {
		t.Fatal(err)
	}
	t.Run("restore", func(t *testing.T) {
		target := filepath.Join(f.root, "invalid-restoration")
		rejectRecovery(t, f.args("restore", backup, target, evidence.HashBytes(data)), target)
	})
	t.Run("backup", func(t *testing.T) {
		target := filepath.Join(f.root, "invalid-snapshot")
		rejectRecovery(t, f.args("backup", f.source, target, ""), target)
	})
}
