package workbench

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestRecoveryDeliveryRequiresIndependentReference(t *testing.T) {
	f := deliverySetup(t)
	base := f.inspect(t, "")
	valid := f.deliveryArgs(base.Digest)
	rejectRecovery(t, valid, f.target)
	f.retain(t, base)
	previewArgs := f.args("inspect", f.backup, f.target, f.digest)
	preview := mustInspect(t, previewArgs)
	ordinary := f.args("restore", f.backup, f.target, f.digest)
	badToken := filepath.Join(f.root, "viewer.token")
	if err := os.WriteFile(badToken, []byte(f.tokens["viewer"]), 0600); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(f.queue, "local-only.json")
	if err := os.WriteFile(inside, auditBytes(t, base), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		valid[:len(valid)-2],
		valid[:len(valid)-4],
		append(slices.Clone(valid), "--at", "2026-12-20T12:55:13Z"),
		append(slices.Clone(valid), "--expect-delivery", base.Digest),
		append(slices.Clone(valid), "--expect-preview", preview.Digest),
		append(slices.Clone(previewArgs), "--ticket-queue", f.queue),
		append(f.deliveryArgs(""), "--expect-delivery", base.Digest),
		append(slices.Clone(ordinary), "--expect-delivery", base.Digest),
		append(slices.Clone(ordinary), "--expect-preview", base.Digest),
		append(f.args("support-counts", f.source, f.target, ""), "--site", "totals", "--ticket-queue", f.queue),
		flagRecovery(valid, "--expect-delivery", preview.Digest),
		flagRecovery(valid, "--expect-delivery", f.digest),
		flagRecovery(valid, "--expect", base.Digest),
		flagRecovery(valid, "--delivery-reference", inside),
		flagRecovery(valid, "--token-file", badToken),
		flagRecovery(valid, "--tenant", "different"),
		flagRecovery(valid, "--environment", "another"),
		flagRecovery(valid, "--region", "remote-site"),
		flagRecovery(valid, "--ticket-queue", f.root),
	} {
		rejectRecovery(t, args, f.target)
	}
	other := filepath.Join(f.root, "another")
	rejectRecovery(t, flagRecovery(valid, "--target", other), other)
	alias := filepath.Join(f.queue, "new")
	rejectRecovery(t, flagRecovery(valid, "--target", alias), alias)
	altered := base
	altered.Counts.Confirmed++
	f.retain(t, altered)
	rejectRecovery(t, valid, f.target)
	altered = base
	altered.Position.Events--
	f.retain(t, altered)
	rejectRecovery(t, valid, f.target)
	if err := os.WriteFile(f.prior, bytes.Replace(auditBytes(t, base), []byte("{"), []byte(`{"untrusted":"forbidden-value",`), 1), 0600); err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, valid, f.target)
	if err := os.WriteFile(f.prior, auditBytes(t, preview), 0600); err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, flagRecovery(valid, "--expect-delivery", preview.Digest), f.target)
	f.retain(t, base)
	f.inspect(t, base.Digest)
	if mustInspect(t, previewArgs) != preview {
		t.Fatal("ordinary preview changed")
	}
	loaded := mustRecover(t, append(ordinary, "--expect-preview", preview.Digest))
	if loaded.Head != f.original.head || loaded.Sequence != f.original.sequence || loaded.SchedulerStarted {
		t.Fatal("read-only comparison changed the original recovery path")
	}
}

func TestRecoveryDeliveryMissingLockedAndMixedStores(t *testing.T) {
	f := deliverySetup(t)
	first := f.inspect(t, "")
	f.retain(t, first)
	valid := f.deliveryArgs(first.Digest)
	original := f.pair(t)
	locked, err := ticket.OpenQueue(f.queue)
	if err != nil {
		t.Fatal(err)
	}
	rejectRecovery(t, valid, f.target)
	if err = locked.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"outbox.db", "receiver.db"} {
		path := filepath.Join(f.queue, name)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		rejectRecovery(t, valid, f.target)
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("reader created an absent store")
		}
		if err := os.WriteFile(path, []byte("incomplete"), 0600); err != nil {
			t.Fatal(err)
		}
		rejectRecovery(t, valid, f.target)
		f.setPair(t, original)
	}
	other := deliverySetup(t)
	mixed := other.pair(t)
	for _, pair := range []deliveryPair{{original.sender, mixed.receiver}, {mixed.sender, original.receiver}, mixed} {
		f.setPair(t, pair)
		rejectRecovery(t, valid, f.target)
	}
	f.setPair(t, original)
	empty := filepath.Join(f.root, "empty")
	freshLocalQueue(t, empty, false)
	rejectRecovery(t, flagRecovery(f.deliveryArgs(""), "--ticket-queue", empty), f.target)
	if err := os.Rename(f.queue, filepath.Join(f.root, "prior-queue")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.queue, 0700); err != nil {
		t.Fatal(err)
	}
	f.setPair(t, original)
	rejectRecovery(t, valid, f.target)
	// Even the same logical stores copied to a different queue root need
	// independent registration before recording a new baseline.
	if next := f.inspect(t, ""); next.Digest == first.Digest {
		t.Fatal("directory replacement was ignored")
	}
}

func TestRecoveryDeliveryAuthorityWithdrawalAndExpiry(t *testing.T) {
	f := deliverySetup(t)
	base := f.inspect(t, "")
	f.retain(t, base)
	approved := f.pair(t)
	valid := f.deliveryArgs(base.Digest)
	control := func(at int, action, id string) {
		t.Helper()
		useQueue(t, f.queue, func(q *ticket.Queue) error { return q.Control(queueClock(at), action, id) })
	}
	control(269, "reconcile", "")
	f.inspect(t, base.Digest)
	for _, test := range []struct {
		action, id string
		at         int
	}{
		{"reconcile", "", 270}, {"revoke", "secondary-fix-1", 11}, {"pause", "", 11}, {"rollback", "", 11},
	} {
		f.setPair(t, approved)
		control(test.at, test.action, test.id)
		before := f.pair(t)
		rejectRecovery(t, valid, f.target)
		rejectRecovery(t, f.deliveryArgs(""), f.target)
		if !bytes.Equal(before.sender, f.pair(t).sender) {
			t.Fatal("refusal changed authorization")
		}
	}
	f.setPair(t, approved)
	// A withdrawal after registration and before the final result must
	// also be observed. Neither the snapshot nor its checkpoint can renew it.
	req, err := parseRecovery(valid)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	_, err = req.runWithClock(func() time.Time {
		reads++
		if reads == 2 {
			control(11, "revoke", "secondary-fix-1")
		}
		return time.Now()
	})
	if !errors.Is(err, errDeliveryProof) {
		t.Fatal("missed late withdrawal", err)
	}
	noRecoveryTarget(t, f.target)
	f.setPair(t, approved)
	alterRecoveryPolicy(t, f.recoveryFixture, func(p *accessPolicy) {
		for i, u := range p.Users {
			if u.Role == "operator" {
				p.Users[i].Revoked = true
			}
		}
	})
	rejectRecovery(t, valid, f.target)
	alterRecoveryPolicy(t, f.recoveryFixture, func(p *accessPolicy) {
		for i, u := range p.Users {
			if u.Role == "admin" {
				p.Users[i].Revoked = true
			}
		}
	})
	rejectRecovery(t, valid, f.target)
	rejectRecovery(t, f.deliveryArgs(""), f.target)
}

func TestRecoveryDeliverySameRegionAndCurrentDeployments(t *testing.T) {
	f := deliverySetup(t)
	p := exampleDesignation(t, f.recoveryFixture)
	setDesignation(t, f.recoveryFixture, p)
	vault, remote := p.Sites[0].Directory, p.Sites[1].Directory
	f.target = filepath.Join(vault, "new")
	args := func(digest string) []string { return append(f.deliveryArgs(digest), "--site", "vault") }
	base := parseAudit[recoveryDelivery](t, runProjection(t, args("")))
	f.retain(t, base)
	valid := args(base.Digest)
	if !parseAudit[recoveryDelivery](t, runProjection(t, valid)).PriorMatched {
		t.Fatal("same-region comparison failed")
	}
	rejectRecovery(t, f.deliveryArgs(base.Digest), f.target)
	bad := filepath.Join(remote, "details")
	rejectRecovery(t, flagRecovery(flagRecovery(valid, "--target", bad), "--site", "totals"), bad)
	far := f
	far.queue = filepath.Join(remote, "outside")
	if err := os.Mkdir(far.queue, 0700); err != nil {
		t.Fatal(err)
	}
	far.setPair(t, f.pair(t))
	rejectRecovery(t, flagRecovery(args(""), "--ticket-queue", far.queue), f.target)
	far.prior = filepath.Join(remote, "prior.json")
	far.retain(t, base)
	rejectRecovery(t, flagRecovery(valid, "--delivery-reference", far.prior), f.target)
	out := runProjection(t, residencyArgs(f.recoveryFixture, "support-counts", f.source, filepath.Join(remote, "summary"), "", "totals"))
	want := supportCounts{Cases: len(f.original.Cases), Reports: len(f.original.Artifacts), Analyses: len(f.original.analyses)}
	if !bytes.Equal(out, append(auditBytes(t, want), '\n')) {
		t.Fatal("extended support projection")
	}
	// Change the primary deployment in a later independent backup. The
	// prior plan cannot silently cover the entire new batch.
	s, h := ticketDesk(t, f.queue, f.source, f.policy)
	res := protectedRequest(h, f.tokens["admin"], "POST", "/api/advisories/sample/rollback", "")
	if err := s.close(); err != nil || res.Code != 200 {
		t.Fatal("cannot stage a new round")
	}
	f.backup = filepath.Join(vault, "new-backup")
	f.digest = mustRecover(t, residencyArgs(f.recoveryFixture, "backup", f.source, f.backup, "", "vault")).Digest
	if !evidence.IsHash(f.digest) {
		t.Fatal("unverified backup")
	}
	rejectRecovery(t, args(base.Digest), f.target)
	rejectRecovery(t, args(""), f.target)
}
