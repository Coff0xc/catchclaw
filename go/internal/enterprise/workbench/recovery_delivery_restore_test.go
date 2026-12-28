package workbench

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

func TestRecoveryDeliveryAnchorsRestore(t *testing.T) {
	f := deliverySetup(t)
	base := f.inspect(t, "")
	f.retain(t, base)
	approved := f.pair(t)
	useQueue(t, f.queue, func(q *ticket.Queue) error { return q.Send(queueClock(12), "restore", 1, "after") })
	recorded := f.inspect(t, base.Digest)
	f.retain(t, recorded)
	useQueue(t, f.queue, func(q *ticket.Queue) error { return q.Control(queueClock(13), "reconcile", "") })
	confirmed := f.inspect(t, recorded.Digest)
	f.retain(t, confirmed)
	current := f.pair(t)
	source, backup := loadRecoveryBytes(t, f.source, localJournalFile), loadRecoveryBytes(t, f.backup, recoveryFile)
	ordinary := f.args("restore", f.backup, f.target, f.digest)
	options := []string{"--ticket-queue", f.queue, "--delivery-reference", f.prior, "--expect-delivery", confirmed.Digest}
	anchored := append(slices.Clone(ordinary), options...)

	// No proper subset of the three-option request can silently produce an
	// ordinary unguarded restoration.
	for mask := 1; mask < 7; mask++ {
		args := slices.Clone(ordinary)
		for i := range 3 {
			if mask&(1<<i) != 0 {
				args = append(args, options[2*i:2*i+2]...)
			}
		}
		rejectRecovery(t, args, f.target)
	}
	viewer := filepath.Join(f.root, "viewer.token")
	if err := os.WriteFile(viewer, []byte(f.tokens["viewer"]), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		flagRecovery(anchored, "--expect-delivery", base.Digest),
		flagRecovery(anchored, "--delivery-reference", filepath.Join(f.root, "absent.json")),
		flagRecovery(anchored, "--token-file", viewer),
		flagRecovery(anchored, "--tenant", "foreign"),
		append(slices.Clone(anchored), "--expect-preview", confirmed.Digest),
	} {
		rejectRecovery(t, args, f.target)
	}
	f.setPair(t, approved)
	rejectRecovery(t, anchored, f.target)
	if !reflect.DeepEqual(f.pair(t), approved) {
		t.Fatal("rejection rewrote delivery stores")
	}
	f.setPair(t, current)

	// The first comparison succeeds. Replaying the old receipts immediately
	// before publication must trigger the second check and remove the empty
	// target directory.
	req, err := parseRecovery(anchored)
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	_, err = req.runWithClock(func() time.Time {
		reads++
		if reads == 3 {
			f.setPair(t, approved)
		}
		return time.Now()
	})
	if !errors.Is(err, errDeliveryProof) || reads != 3 || !reflect.DeepEqual(f.pair(t), approved) {
		t.Fatalf("final comparison missed the changed delivery state: %v, checks %d", err, reads)
	}
	noRecoveryTarget(t, f.target)
	rejectRecovery(t, anchored, f.target)
	f.setPair(t, current)

	// Both independent comparisons can guard the same restore. The recovered
	// workspace must retain its journal through a subsequent process restart.
	preview := mustInspect(t, f.args("inspect", f.backup, f.target, f.digest))
	restored := mustRecover(t, append(slices.Clone(anchored), "--expect-preview", preview.Digest))
	if !restored.DeliveryAnchorMatched || restored.Head != f.original.head || restored.Sequence != f.original.sequence || restored.SchedulerStarted {
		t.Fatal("restore does not attest to the required continuity check")
	}
	s, err := newSession(f.target, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	state := s.read()
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if state.head != f.original.head || state.sequence != f.original.sequence {
		t.Fatal("restored journal differs after restart")
	}
	replayed := mustRecover(t, f.args("backup", f.target, filepath.Join(f.root, "replayed"), ""))
	if replayed.DeliveryAnchorMatched || replayed.Digest != f.digest || !reflect.DeepEqual(f.pair(t), current) ||
		!bytes.Equal(source, loadRecoveryBytes(t, f.source, localJournalFile)) || !bytes.Equal(backup, loadRecoveryBytes(t, f.backup, recoveryFile)) {
		t.Fatal("restore changed original material or later backup")
	}
	t.Logf("six incomplete option combinations and two rollback timings rejected; anchored restore reopened %d journal entries without changing either delivery store", restored.Sequence)
}
