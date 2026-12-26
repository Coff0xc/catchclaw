package workbench

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type tenantReceipt struct {
	status   auditStatus
	raw, ack []byte
}

func (s *tenantSite) preparePage(t *testing.T) tenantReceipt {
	t.Helper()
	api := s.audit()
	before := api.status(t)
	raw := api.call(t, "page", before.Revision, nil, 200)
	pending := api.status(t)
	ack, err := AuditReceipt(raw)
	if err != nil || pending.State != "pending" || pending.Attempts != 1 || !bytes.Equal(api.call(t, "verify", pending.Revision, raw, 200), ack) {
		t.Fatal("inconsistent offline or protected receipt")
	}
	for _, private := range []string{s.tenant, s.caseID, s.pending, "support-mcp", "local-operator", "subject-operator", s.loginTokens["admin"]} {
		if bytes.Contains(raw, []byte(private)) || bytes.Contains(ack, []byte(private)) {
			t.Fatal("audit data was not redacted")
		}
	}
	return tenantReceipt{pending, raw, ack}
}

func (s *tenantSite) rejectOtherPage(t *testing.T, p, q tenantReceipt) {
	t.Helper()
	if p.status.SourceID == q.status.SourceID || p.status.BatchID == q.status.BatchID {
		t.Fatal("shared audit identity")
	}
	a := s.audit()
	before := s.s.read().head
	a.call(t, "verify", p.status.Revision, q.raw, 409)
	a.call(t, "receipt", p.status.Revision, q.ack, 409)
	a.call(t, "page", q.status.Revision, nil, 409)
	if a.status(t) != p.status || !bytes.Equal(a.call(t, "page", p.status.Revision, nil, 200), p.raw) || s.s.read().head != before {
		t.Fatal("foreign batch or duplicate download moved the local cursor")
	}
}

func (s *tenantSite) acknowledge(t *testing.T, p tenantReceipt) {
	t.Helper()
	a := s.audit()
	a.call(t, "receipt", p.status.Revision, p.ack, 200)
	after := a.status(t)
	if after.HasMore || after.State != "acknowledged" || after.Through != p.status.HighWater || after.ReceiptID == "" {
		t.Fatal("unconfirmed receipt")
	}
	h := s.s.read().head
	a.call(t, "receipt", after.Revision, p.ack, 200)
	if a.status(t) != after || s.s.read().head != h {
		t.Fatal("duplicate acknowledgement changed the ledger")
	}
}

type tenantBackup struct {
	state                 snapshot
	views                 [][]byte
	grants                map[string]string
	directory             identity.DirectoryVersion
	cursor                auditStatus
	source, backup        string
	saved                 recoveryReport
	old                   map[string]string
	saveTime, restoreTime time.Duration
}

func (s *tenantSite) views(t *testing.T) [][]byte {
	t.Helper()
	var out [][]byte
	for _, path := range []string{"/api/home", "/api/cases", s.route, "/api/cases/" + s.pending, "/api/analysis/catalog", "/api/audit", auditRoute} {
		role := "admin"
		if path == "/api/home" {
			role = "viewer"
		}
		out = append(out, s.call(t, "GET", path, role, nil, 200))
	}
	return out
}

func (s *tenantSite) freeze(t *testing.T, completed, pending tenantReceipt) tenantBackup {
	t.Helper()
	a := s.audit()
	a.call(t, "failed", pending.status.Revision, nil, 200)
	cursor := a.status(t)
	if cursor.State != "failed" || cursor.Through != completed.status.HighWater || cursor.Count != 1 || cursor.Attempts != 1 || !cursor.HasMore {
		t.Fatal("wrong pending audit handover")
	}
	snap := tenantBackup{views: s.views(t), state: s.s.read(), grants: s.s.access.operatorRevisions(), directory: s.s.access.directory.Version(), cursor: cursor,
		source: s.source, backup: filepath.Join(s.root, "tenant-backup"), old: s.loginTokens}
	if len(snap.grants) != 2 || s.s.checkState.Enabled || len(snap.state.Artifacts) != 2 || len(snap.state.runs[s.caseID]) != 1 ||
		len(snap.state.history[s.caseID]) != 2 || len(snap.state.history[s.pending]) != 1 || snap.state.assignments[s.pending].Status != "assigned" {
		t.Fatal("incomplete isolated workspace")
	}
	s.close(t)
	before := loadRecoveryBytes(t, snap.source, localJournalFile)
	started := time.Now()
	snap.saved = mustRecover(t, s.offline("backup", snap.source, snap.backup, ""))
	snap.saveTime = time.Since(started)
	raw := loadRecoveryBytes(t, snap.backup, recoveryFile)
	if !bytes.Equal(before, loadRecoveryBytes(t, snap.source, localJournalFile)) || snap.saved.Scope != boundary(s.cfg.Scope) ||
		snap.saved.Digest != evidence.HashBytes(raw) || snap.saved.Sequence != snap.state.sequence || snap.saved.Head != snap.state.head ||
		snap.saved.Cases != 5 || snap.saved.Originals != 2 || snap.saved.Analyses != 1 || snap.saved.DirectoryGeneration != snap.directory.Generation {
		t.Fatal("closed-source backup failed reconciliation")
	}
	for _, token := range snap.old {
		if bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(evidence.HashBytes([]byte(token)))) {
			t.Fatal("snapshot contains a login")
		}
	}
	return snap
}

func (s *tenantSite) rejectSwaps(t *testing.T, own, other tenantBackup) {
	t.Helper()
	target := filepath.Join(s.root, "reject")
	args := s.offline("restore", own.backup, target, own.saved.Digest)
	for _, invalid := range [][]string{
		flagRecovery(args, "--expect", other.saved.Digest),
		flagRecovery(args, "--tenant", other.saved.Scope.TenantID),
		s.offline("restore", other.backup, target, other.saved.Digest),
		s.offline("backup", other.source, target, ""),
	} {
		rejectRecovery(t, invalid, target)
	}
	broken := filepath.Join(s.root, "damaged")
	if err := os.Mkdir(broken, 0700); err != nil {
		t.Fatal(err)
	}
	raw := loadRecoveryBytes(t, own.backup, recoveryFile)
	raw[len(raw)/2] ^= 1
	if err := os.WriteFile(filepath.Join(broken, recoveryFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, flagRecovery(args, "--source", broken), target)
	if s.dir.Generation > 1 {
		s.dir.Generation--
		s.writeDirectory(t)
		rejectRecovery(t, args, target)
		s.dir.Generation++
		s.writeDirectory(t)
	}
}

func (s *tenantSite) assertRestored(t *testing.T, p tenantBackup) {
	t.Helper()
	for _, token := range p.old {
		tenantDenied(t, protectedRequest(s.h, token, "GET", "/api/session", ""))
	}
	if s.s.access.directory.Version() != p.directory || !reflect.DeepEqual(s.s.access.operatorRevisions(), p.grants) {
		t.Fatal("restored different authority")
	}
	w := s.s.read()
	if w.head != p.state.head || w.sequence != p.state.sequence || w.dispatchDigest != p.state.dispatchDigest ||
		!reflect.DeepEqual(w.Workspace, p.state.Workspace) || !reflect.DeepEqual(w.runs, p.state.runs) ||
		!reflect.DeepEqual(w.assignments, p.state.assignments) || !reflect.DeepEqual(w.history, p.state.history) ||
		!reflect.DeepEqual(w.inbox, p.state.inbox) || !reflect.DeepEqual(w.audit, p.state.audit) || !reflect.DeepEqual(w.linkAssets(), p.state.linkAssets()) ||
		!bytes.Equal(w.analyses["catalog"].raw, p.state.analyses["catalog"].raw) || s.audit().status(t) != p.cursor {
		t.Fatal("restored cases, original bytes, source links, assignments, inbox or pending work diverged")
	}
	for i, view := range s.views(t) {
		if !bytes.Equal(view, p.views[i]) {
			t.Fatalf("protected view %d changed across recovery", i)
		}
	}
	if s.s.checks != nil {
		checks := s.s.viewChecks()
		if checks.Enabled || !checks.NextAt.IsZero() || checks.Round != 1 || checks.Coverage.Pending != 1 || !checks.Authorized {
			t.Fatal("paused plan or pending task changed")
		}
		if res := postedCheck(s.h, s.loginTokens["operator"], "/api/checks", tenantChange); res.Code != 200 || s.s.read().head != p.state.head ||
			s.s.viewChecks().Round != 1 {
			t.Fatal("completed dispatch repeated")
		}
	} else {
		s.call(t, "GET", "/api/checks", "admin", nil, 404)
	}
}

func (s *tenantSite) restore(t *testing.T, p tenantBackup, completed, pending tenantReceipt) {
	t.Helper()
	target := filepath.Join(s.root, "tenant-restored")
	started := time.Now()
	restored := mustRecover(t, s.offline("restore", p.backup, target, p.saved.Digest))
	p.restoreTime = time.Since(started)
	compare := p.saved
	compare.Action = "restore"
	if compare != restored {
		t.Fatal("recovery report differs from independent manifest")
	}
	s.open(t, target)
	s.assertRestored(t, p)
	s.close(t)
	// An independent second open and backup must be identical before
	// approval. The recovery command itself never retries a failed page.
	same := mustRecover(t, s.offline("backup", target, filepath.Join(s.root, "reopened"), ""))
	if same != p.saved {
		t.Fatal("reopening moved the cursor or changed the snapshot")
	}
	s.open(t, target)
	s.assertRestored(t, p)
	a := s.audit()
	a.call(t, "receipt", p.cursor.Revision, completed.ack, 409)
	a.call(t, "receipt", p.cursor.Revision, pending.ack, 409)
	if a.status(t) != p.cursor {
		t.Fatal("old receipt or unapproved retry advanced the cursor")
	}
	retry := a.call(t, "page", p.cursor.Revision, nil, 200)
	resumed := a.status(t)
	if !bytes.Equal(retry, pending.raw) || resumed.Attempts != 2 || resumed.State != "retried" || resumed.Through != p.cursor.Through {
		t.Fatal("retry changed the failed page")
	}
	pending.status = resumed
	s.acknowledge(t, pending)
	if a.status(t).Through != p.cursor.Through+1 {
		t.Fatal("acknowledged beyond the single pending record")
	}
	t.Logf("tenant=%s backup=%s restore=%s bytes=%d journal=%d dispatch=%d authority=%d cases=%d originals=%d links=%d audit=%d+1 receipts=2 retries=1",
		s.tenant, p.saveTime, p.restoreTime, p.saved.Bytes, p.saved.Sequence, p.saved.DispatchEvents, p.directory.Generation, p.saved.Cases, p.saved.Originals, len(p.state.linkAssets()), p.cursor.Through)
	// A later administrator withdrawal also applies to the old backup.
	s.close(t)
	s.dir.Generation++
	s.dir.Users.Resources[0].Active = false
	s.writeDirectory(t)
	rejected := filepath.Join(s.root, "withdrawn")
	rejectRecovery(t, s.offline("restore", p.backup, rejected, p.saved.Digest), rejected)
	rejectRecovery(t, s.offline("backup", target, rejected, ""), rejected)
}

func TestTenantIsolatedRecovery(t *testing.T) {
	a, b := newTenantSite(t, "example-enterprise"), newTenantSite(t, "second-enterprise")
	a.seed(t)
	b.seed(t)
	if a.caseID == b.caseID || a.pending == b.pending {
		t.Fatal("case identities lack a scope")
	}
	a.assertForeignDenied(t, b)
	b.assertForeignDenied(t, a)
	tenantRevokeWhileQueued(t, a, b)
	tenantConcurrentAccess(t, a, b)

	firstA, firstB := a.preparePage(t), b.preparePage(t)
	a.rejectOtherPage(t, firstA, firstB)
	b.rejectOtherPage(t, firstB, firstA)
	a.acknowledge(t, firstA)
	b.acknowledge(t, firstB)
	for _, s := range []*tenantSite{a, b} {
		if !bytes.Equal(s.original, s.call(t, "GET", "/api/reports/r1", "operator", nil, 200)) {
			t.Fatal("source changed")
		}
	}
	secondA, secondB := a.preparePage(t), b.preparePage(t)
	a.rejectOtherPage(t, secondA, secondB)
	b.rejectOtherPage(t, secondB, secondA)
	stateA, stateB := a.freeze(t, firstA, secondA), b.freeze(t, firstB, secondB)
	if stateA.saved.Digest == stateB.saved.Digest || stateA.saved.DispatchEvents == 0 || stateB.saved.DispatchEvents != 0 {
		t.Fatal("scope or driver confusion")
	}
	a.rejectSwaps(t, stateA, stateB)
	b.rejectSwaps(t, stateB, stateA)
	a.restore(t, stateA, firstA, secondA)
	b.restore(t, stateB, firstB, secondB)
}
