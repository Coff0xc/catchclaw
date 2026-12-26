package workbench

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func noRecoveryTarget(t *testing.T, target string) {
	t.Helper()
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preview or failed comparison published a target")
	}
	entries, err := os.ReadDir(filepath.Dir(target))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".catchclaw-recovery-") {
			t.Fatal("preview left staging files")
		}
	}
}

func mustInspect(t *testing.T, args []string) recoveryPreview {
	t.Helper()
	data := runProjection(t, args)
	var p recoveryPreview
	if json.Unmarshal(data, &p) != nil || p.Schema != "catchclaw.recovery-preview/v1" || p.Action != "inspect" ||
		p.Mode != "synthetic" || p.SchedulerStarted || !evidence.IsHash(p.Digest) ||
		!bytes.Equal(data, append(auditBytes(t, p), '\n')) {
		t.Fatal("preview contained unexpected fields or status")
	}
	return p
}

func plannedAt(t *testing.T, args []string, at time.Time) recoveryReport {
	t.Helper()
	req, err := parseRecovery(args)
	if err != nil {
		t.Fatal(err)
	}
	r, err := req.runWithClock(func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRecoveryPreviewOwnerDeadlinesAuditAndRestart(t *testing.T) {
	f := ownerWorkflow(t)
	task := ownerTask(f)
	proof := ownerOpen(f, "operator")
	f.call("operator", "POST", f.route+"/receipt", receiptBody(proof), 200)
	receipt := f.s.current.inbox.delivery[f.id].receipt
	active := f.s.deliveryAuthorityLocked(task.DueAt).ownerTimer(f.s.current, f.s.checkState)
	if !active.Covers(task) {
		t.Fatal("fixture lacks a verified pre-restore receipt")
	}
	a := auditFixture{dir: f.dir, policy: f.policy, tokens: f.key, s: f.s, h: auditMux(f.s)}
	page := a.call(t, "page", a.status(t).Revision, nil, 200)
	a.call(t, "failed", a.status(t).Revision, nil, 200)
	a.seed(t, 1)
	pending := a.status(t)
	if pending.State != "failed" || !pending.Newer || pending.Through != 0 {
		t.Fatal("fixture lacks an unconfirmed page and newer evidence")
	}
	if err := f.s.close(); err != nil {
		t.Fatal(err)
	}
	f.s = nil
	root := t.TempDir()
	src := recoveryFixture{root: root, source: f.dir, policy: f.policy, tokens: f.key, secret: filepath.Join(root, "admin.token")}
	if err := os.WriteFile(src.secret, []byte(src.tokens["admin"]), 0600); err != nil {
		t.Fatal(err)
	}
	original := loadRecoveryBytes(t, src.source, localJournalFile)
	backup, target := filepath.Join(root, "snapshot"), filepath.Join(root, "restored")
	saved := mustRecover(t, src.args("backup", src.source, backup, ""))
	raw := loadRecoveryBytes(t, backup, recoveryFile)
	inspect := src.args("inspect", backup, target, saved.Digest)
	restore := src.args("restore", backup, target, saved.Digest)
	initial := mustInspect(t, inspect)
	if initial.Tasks != 5 || initial.Reconfirm != 1 || initial.Periodic != "paused" ||
		initial.PendingEvidence != 1 || initial.CurrentReceipt != "waiting" || initial.Reassign != 0 || initial.Overdue != 0 ||
		initial.AuditPending != pending.Count+1 || initial.AuditPage != "failed" {
		t.Fatalf("unexpected preview %+v", initial)
	}
	out := auditBytes(t, initial)
	for _, secret := range []string{src.policy, src.tokens["admin"], evidence.HashBytes([]byte(src.tokens["admin"])),
		f.grant.Approval, f.grant.Dispatch.SubjectRef, pending.SourceID, pending.BatchID, proof.Revision, task.ID,
		f.id, "local-operator", "example-enterprise", "sensitive-fixture", saved.Digest, saved.Head} {
		if secret == "" || bytes.Contains(out, []byte(secret)) {
			t.Fatal("reported sensitive data or internal references")
		}
	}
	before := plannedAt(t, inspect, task.DueAt.Add(-time.Nanosecond)).Preview
	due := plannedAt(t, inspect, task.DueAt).Preview
	cutoff := plannedAt(t, inspect, task.ExpiresAt).Preview
	if *before != initial || *due != *plannedAt(t, inspect, task.ExpiresAt.Add(-time.Nanosecond)).Preview ||
		due.Reconfirm != 1 || due.Reassign != 3 || due.Overdue != 3 || due.CurrentReceipt != "waiting" ||
		cutoff.CurrentReceipt != "expired" || cutoff.PendingEvidence != 1 || cutoff.Reassign != 3 ||
		initial.Digest == due.Digest || cutoff.Digest == due.Digest {
		t.Fatalf("incorrect boundary projection %+v %+v", due, cutoff)
	}
	noRecoveryTarget(t, target)
	for _, crossing := range []struct {
		before, after time.Time
		digest        string
	}{
		{task.DueAt.Add(-time.Nanosecond), task.DueAt, initial.Digest},
		{task.ExpiresAt.Add(-time.Nanosecond), task.ExpiresAt, due.Digest},
	} {
		req, err := parseRecovery(append(restore, "--expect-preview", crossing.digest))
		if err != nil {
			t.Fatal(err)
		}
		// Cross the exact cutoff only after the target directory is made.
		_, err = req.runWithClock(func() time.Time {
			if _, e := os.Lstat(target); e == nil {
				return crossing.after
			}
			return crossing.before
		})
		if !errors.Is(err, errPreviewChanged) {
			t.Fatalf("stale comparison: %v", err)
		}
		noRecoveryTarget(t, target)
	}
	loaded := plannedAt(t, append(restore, "--expect-preview", due.Digest), task.DueAt)
	if loaded.Head != saved.Head || loaded.Sequence != saved.Sequence || loaded.Digest != saved.Digest ||
		!evidence.IsHash(loaded.RestoredDigest) || loaded.RestoredDigest == saved.Digest || loaded.SchedulerStarted {
		t.Fatal("restore changed the journal or carried the original signature epoch")
	}
	f.dir = target
	f.open()
	a.s, a.h = f.s, auditMux(f.s)
	if f.s.current.inbox.delivery[f.id].receipt != receipt || a.status(t) != pending ||
		f.s.checkState.Enabled || f.s.checkState.Coverage.Overdue != 0 || f.s.current.head != saved.Head {
		t.Fatal("restore published projected actions")
	}
	restored := f.s.deliveryAuthorityLocked(task.DueAt).ownerTimer(f.s.current, f.s.checkState)
	if restored.Covers(ownerTask(f)) {
		t.Fatal("restored database inherited a current receipt")
	}
	f.s.pulse(task.DueAt.Add(-time.Nanosecond))
	if f.s.current.head != saved.Head {
		t.Fatal("early sweep")
	}
	offset := len(f.s.checkState.Events)
	expected := f.s.checkState.PreviewPausedSweep(task.DueAt, restored)
	if len(expected) != due.Reassign || ownerTask(f).Overdue || len(f.s.checkState.Events) != offset {
		t.Fatal("preview mutated the in-memory task or event history")
	}
	f.s.pulse(task.DueAt)
	state := f.s.checkState
	if f.s.checkError || len(state.Events)-offset != due.Reassign || state.Coverage.Overdue != due.Overdue ||
		state.Coverage.Pending != due.PendingEvidence || state.CurrentReceipt(task.ExpiresAt).Status != cutoff.CurrentReceipt ||
		!ownerTask(f).Overdue || state.Enabled || f.s.current.sequence != loaded.Sequence+1 {
		t.Fatal("real first tick diverged from preview")
	}
	for i, event := range state.Events[offset:] {
		expected[i].Sequence = event.Sequence
		if event != expected[i] || event.Kind != "reassigned" || event.Reason != "timeout" || !event.At.Equal(task.DueAt) {
			t.Fatal("unexpected first-tick effect")
		}
	}
	head := f.s.current.head
	f.open()
	f.s.pulse(task.ExpiresAt)
	a.s, a.h = f.s, auditMux(f.s)
	if f.s.current.head != head || len(f.s.checkState.Events) != len(state.Events) || f.s.checkError ||
		a.status(t).State != "failed" || a.status(t).Through != pending.Through ||
		!bytes.Equal(a.call(t, "page", a.status(t).Revision, nil, 200), page) {
		t.Fatal("restart repeated work, acknowledged or changed a frozen page")
	}
	if err := f.s.close(); err != nil {
		t.Fatal(err)
	}
	f.s = nil
	next, unused := filepath.Join(root, "later"), filepath.Join(root, "unused")
	after := mustRecover(t, src.args("backup", target, next, ""))
	recheck := plannedAt(t, src.args("inspect", next, unused, after.Digest), task.ExpiresAt).Preview
	if recheck.Reconfirm != 0 || recheck.Reassign != 0 || recheck.Overdue != due.Overdue ||
		recheck.AuditPending != initial.AuditPending+1 || recheck.AuditPage != "retried" {
		t.Fatalf("re-counted a stale signature, a completed transfer or an audit control %+v", recheck)
	}
	noRecoveryTarget(t, unused)
	if !bytes.Equal(raw, loadRecoveryBytes(t, backup, recoveryFile)) ||
		!bytes.Equal(original, loadRecoveryBytes(t, src.source, localJournalFile)) {
		t.Fatal("source changed")
	}
	t.Logf("tasks %d, renew %d, due transfers %d, missing evidence %d, cutoff %s, unconfirmed audit %d (%d frozen + 1 newer), restart duplicates 0",
		initial.Tasks, initial.Reconfirm, due.Reassign, due.PendingEvidence, cutoff.CurrentReceipt, initial.AuditPending, pending.Count)
}

func TestRecoveryPreviewPriorRoundAndLeadExpiry(t *testing.T) {
	f := recoveryWorkspace(t)
	alterRecoveryPolicy(t, f, func(p *accessPolicy) {
		for i := range p.Users {
			p.Users[i].Expires = time.Now().UTC().Add(48 * time.Hour)
		}
	})
	s, err := newSession(f.source, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	actor := leasedActor(t, s, f.tokens["admin"])
	advance := func(c dispatch.Command, at time.Time) {
		t.Helper()
		if err := s.advance(&c, at, actor, "1"); err != nil {
			_ = s.close()
			t.Fatal(err)
		}
	}
	now := s.checkState.LastAt.Add(time.Minute)
	advance(dispatch.Command{Action: "manual"}, now)
	var assigned string
	for _, task := range s.checkState.Tasks {
		if task.Status == "assigned" {
			assigned = task.ID
			break
		}
	}
	advance(dispatch.Command{Action: "reassign", TaskID: assigned, Reason: "absent"}, now.Add(time.Second))
	advance(dispatch.Command{Action: "exclude", LeadID: s.checkState.Leads[0].ID, Reason: "temporarily-excluded"}, now.Add(2*time.Second))
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if len(s.checkState.PastChecks) != 1 || s.checkState.Leads[0].ExcludedUntil.IsZero() {
		t.Fatal("fixture lacks a retained request or excluded lead")
	}
	old := s.checkState.PastChecks[0].Task.ExpiresAt
	until := s.checkState.Leads[0].ExcludedUntil
	backup, target := filepath.Join(f.root, "saved"), filepath.Join(f.root, "new")
	saved := mustRecover(t, f.args("backup", f.source, backup, ""))
	args := f.args("inspect", backup, target, saved.Digest)
	before := plannedAt(t, args, old.Add(-time.Nanosecond)).Preview
	after := plannedAt(t, args, old).Preview
	if before.ExpiredArchive != 0 || after.ExpiredArchive != 1 || after.CurrentReceipt != "waiting" ||
		after.Reassign != 2 || after.Overdue != 3 || before.Digest == after.Digest {
		t.Fatal("confused an older cutoff with the current request or repeated a prior reassignment")
	}
	held := plannedAt(t, args, until.Add(-time.Nanosecond)).Preview
	released := plannedAt(t, args, until).Preview
	if held.Reopen != 0 || released.Reopen != 1 || held.Digest == released.Digest || released.CurrentReceipt != "expired" {
		t.Fatal("missed the exact lead exclusion boundary")
	}
	noRecoveryTarget(t, target)
	plannedAt(t, append(f.args("restore", backup, target, saved.Digest), "--expect-preview", released.Digest), until)
	restored, err := newSession(target, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.close()
	restored.pulse(until)
	v := restored.checkState
	if restored.checkError || v.Coverage.Unclaimed != released.Reopen || v.Coverage.Overdue != released.Overdue || v.Leads[0].Status != "pending" {
		t.Fatal("first sweep disagreed with the archived request and expired exclusion forecast")
	}
}
