package workbench

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type deliveryFixtureOffline struct {
	recoveryFixture
	queue, backup, target, prior, digest string
	handoff                              []byte
}

// Use the real scoped handler to obtain the three-deployment comparison.
// It is never bound to a socket.
func preparedDeliveryDesk(t *testing.T, root, queue string) deliveryFixtureOffline {
	t.Helper()
	policy, tokens := makePolicy(t)
	f := deliveryFixtureOffline{recoveryFixture: recoveryFixture{root: root, tokens: tokens, policy: policy,
		source: filepath.Join(root, "workspace"), secret: filepath.Join(root, "admin.token")}, queue: queue,
		backup: filepath.Join(root, "snapshot"), target: filepath.Join(root, "unused"), prior: filepath.Join(root, "reference.json")}
	if err := os.WriteFile(f.secret, []byte(tokens["admin"]), 0600); err != nil {
		t.Fatal(err)
	}
	s, h := ticketDesk(t, queue, f.source, f.policy)
	defer s.close()
	if res := protectedRequest(h, tokens["admin"], "POST", "/api/advisories/sample/upgrade", ""); res.Code != 200 {
		t.Fatal("missing scoped deployment review", res.Code)
	}
	raw := protectedRequest(h, tokens["operator"], "GET", ticketAPI+"template/default", "").Body.Bytes()
	rev := currentRevision(t, h, tokens["operator"], raw)
	f.handoff = downloadHandoff(t, h, tokens["operator"], rev, raw)
	f.original = s.read()
	return f
}

func deliverySetup(t *testing.T) deliveryFixtureOffline {
	t.Helper()
	root := t.TempDir()
	queue := filepath.Join(root, "queue")
	freshLocalQueue(t, queue, false)
	f := preparedDeliveryDesk(t, root, queue)
	stageHandoff(t, queue, f.handoff, "secondary")
	f.digest = mustRecover(t, f.args("backup", f.source, f.backup, "")).Digest
	return f
}

func (f deliveryFixtureOffline) deliveryArgs(expected string) []string {
	action := deliveryReference
	if expected != "" {
		action = inspectDelivery
	}
	args := append(f.args(action, f.backup, f.target, f.digest), "--ticket-queue", f.queue)
	if expected != "" {
		args = append(args, "--delivery-reference", f.prior, "--expect-delivery", expected)
	}
	return args
}

func (f deliveryFixtureOffline) retain(t *testing.T, mark recoveryDelivery) {
	t.Helper()
	if err := os.WriteFile(f.prior, auditBytes(t, mark), 0600); err != nil {
		t.Fatal(err)
	}
}

type deliveryPair struct{ sender, receiver []byte }

func (f deliveryFixtureOffline) pair(t *testing.T) deliveryPair {
	t.Helper()
	return deliveryPair{loadRecoveryBytes(t, f.queue, "outbox.db"), loadRecoveryBytes(t, f.queue, "receiver.db")}
}

// Only the fixture replays frozen test bytes. Both real commands open the
// existing stores read-only, including during every rejection.
func (f deliveryFixtureOffline) setPair(t *testing.T, p deliveryPair) {
	t.Helper()
	for file, raw := range map[string][]byte{"outbox.db": p.sender, "receiver.db": p.receiver} {
		if err := os.WriteFile(filepath.Join(f.queue, file), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func (f deliveryFixtureOffline) inspect(t *testing.T, expected string) recoveryDelivery {
	t.Helper()
	before := f.pair(t)
	source, backup := loadRecoveryBytes(t, f.source, localJournalFile), loadRecoveryBytes(t, f.backup, recoveryFile)
	args := f.deliveryArgs(expected)
	data := runProjection(t, args)
	var mark recoveryDelivery
	if json.Unmarshal(data, &mark) != nil || mark.Schema != deliverySchema || mark.Mode != "synthetic" || !evidence.IsHash(mark.Digest) ||
		mark.PriorMatched != (expected != "") || !bytes.Equal(data, append(auditBytes(t, mark), '\n')) ||
		!bytes.Equal(data, runProjection(t, args)) {
		t.Fatal("non-repeatable or unexpected local delivery report")
	}
	for _, secret := range []string{f.digest, f.root, "queue_ref", "item_id", "case_digest", "owner-mcp", "mcp-secondary", "example-enterprise",
		"outbox.db", "receiver.db", "delivery_id", "approval_id", "receipt_id", "secondary-fix-1", "triage-desk", f.tokens["admin"], evidence.HashBytes([]byte(f.tokens["admin"]))} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatal("disclosed private delivery metadata")
		}
	}
	if !reflect.DeepEqual(before, f.pair(t)) || !bytes.Equal(source, loadRecoveryBytes(t, f.source, localJournalFile)) ||
		!bytes.Equal(backup, loadRecoveryBytes(t, f.backup, recoveryFile)) {
		t.Fatal("read changed a source store")
	}
	noRecoveryTarget(t, f.target)
	return mark
}

func TestRecoveryDeliveryProgressAndRollbacks(t *testing.T) {
	f := deliverySetup(t)
	approved := f.pair(t)
	first := f.inspect(t, "")
	if first.Counts != (ticket.DeliveryCounts{Pending: 1, Approval: 1, Evidence: 1}) || len(first.Position.Steps) != 0 {
		t.Fatalf("missing pending or held work %+v", first.Counts)
	}
	f.retain(t, first)
	send := func(key, stop string) ticket.QueueView {
		return useQueue(t, f.queue, func(q *ticket.Queue) error { return q.Send(queueClock(12), key, 1, stop) })
	}
	// Hold the synthetic timestamp constant. Timestamps and counts alone
	// cannot distinguish these different durable states.
	send("same", "before")
	reserved := f.pair(t)
	held := f.inspect(t, first.Digest)
	if held.Counts != first.Counts || len(held.Position.Steps) != 1 || held.Position.Steps[0] != "pending_send" {
		t.Fatal("reservation was not preserved")
	}
	f.retain(t, held)
	send("same", "after")
	lost := f.pair(t)
	recorded := f.inspect(t, held.Digest)
	if recorded.Counts != (ticket.DeliveryCounts{Recorded: 1, Approval: 1, Evidence: 1}) {
		t.Fatal("lost reply became a local acknowledgement")
	}
	f.retain(t, recorded)
	f.setPair(t, reserved)
	rejectRecovery(t, f.deliveryArgs(recorded.Digest), f.target)
	f.setPair(t, lost)
	useQueue(t, f.queue, func(q *ticket.Queue) error { return q.Control(queueClock(12), "reconcile", "") })
	confirmed := f.inspect(t, recorded.Digest)
	if confirmed.Counts != (ticket.DeliveryCounts{Confirmed: 1, Approval: 1, Evidence: 1}) {
		t.Fatal("confirmed receipt missing")
	}
	f.retain(t, confirmed)
	if v := send("same", ""); v.Transfers != 1 || v.Recorded != 1 {
		t.Fatal("repeated send duplicated a receipt")
	}
	retried := f.inspect(t, confirmed.Digest)
	if !reflect.DeepEqual(retried, confirmed) {
		t.Fatal("retry changed the retained evidence")
	}
	latest := f.pair(t)
	f.setPair(t, approved)
	send("other-request", "")
	divergent := f.pair(t)
	for name, pair := range map[string]deliveryPair{
		"outbox only":   {lost.sender, latest.receiver},
		"receiver only": {latest.sender, reserved.receiver},
		"both approved": approved, "both reserved": reserved, "both recorded": lost,
		"same counts and different request": divergent,
	} {
		t.Run(name, func(t *testing.T) {
			f.setPair(t, pair)
			rejectRecovery(t, f.deliveryArgs(confirmed.Digest), f.target)
			if !reflect.DeepEqual(f.pair(t), pair) {
				t.Fatal("rejection rewrote the queue")
			}
		})
	}
	f.setPair(t, latest)
	if !reflect.DeepEqual(f.inspect(t, confirmed.Digest), confirmed) {
		t.Fatal("original evidence missing after restart")
	}
	t.Logf("receiver/local 0/0 -> 1/0 -> 1/1, retry 1/1, %d queue events, paired and one-sided rollbacks held", confirmed.Position.Events)
}

func TestRecoveryDeliveryRetainsIndependentDeploymentsAndRouting(t *testing.T) {
	f := deliverySetup(t)
	first := f.inspect(t, "")
	f.retain(t, first)
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "cmd", "ticket-queue", "testdata", "live.json"))
	if err != nil {
		t.Fatal(err)
	}
	approval, err := ticket.ParseQueueApproval(raw)
	if err != nil {
		t.Fatal(err)
	}
	useQueue(t, f.queue, func(q *ticket.Queue) error { return q.Approve(queueClock(10), approval) })
	// An additional grant changes the registered authorization set, even
	// when the same workspace, queue and deployment evidence are still valid.
	rejectRecovery(t, f.deliveryArgs(first.Digest), f.target)
	approved := f.inspect(t, "")
	if approved.Counts != (ticket.DeliveryCounts{Pending: 2, Evidence: 1}) {
		t.Fatal("both grants required")
	}
	f.retain(t, approved)
	useQueue(t, f.queue, func(q *ticket.Queue) error { return q.Send(queueClock(11), "both", 2, "after") })
	interrupted := f.inspect(t, approved.Digest)
	if interrupted.Counts != (ticket.DeliveryCounts{Recorded: 1, Pending: 1, Evidence: 1}) {
		t.Fatal("lost or duplicated a mixed batch")
	}
	f.retain(t, interrupted)
	sent := useQueue(t, f.queue, func(q *ticket.Queue) error { return q.Send(queueClock(12), "both", 2, "") })
	recovered := f.inspect(t, interrupted.Digest)
	if sent.Transfers != 2 || sent.Recorded != 2 || recovered.Counts != (ticket.DeliveryCounts{Confirmed: 2, Evidence: 1}) {
		t.Fatal("lost an independent confirmation")
	}
	beforeFallback := f.pair(t)
	f.retain(t, recovered)
	h := sent.Outbox[0]
	useQueue(t, f.queue, func(q *ticket.Queue) error { return q.Callback(queueClock(13), h.ID, h.Recipient, "reject") })
	next := f.inspect(t, recovered.Digest)
	if next.Counts != (ticket.DeliveryCounts{Pending: 1, Confirmed: 1, Evidence: 1}) || len(next.Position.Steps) != 2 {
		t.Fatal("historical receipt substituted for current delivery")
	}
	f.retain(t, next)
	sent = useQueue(t, f.queue, func(q *ticket.Queue) error { return q.Send(queueClock(14), "backup", 1, "") })
	if sent.Transfers != 3 || sent.Recorded != 3 || len(sent.Outbox) != 3 {
		t.Fatal("incorrect fallback count")
	}
	h = sent.Outbox[2]
	useQueue(t, f.queue, func(q *ticket.Queue) error { return q.Callback(queueClock(15), h.ID, h.Recipient, "accept") })
	last := f.inspect(t, next.Digest)
	if last.Counts != recovered.Counts || len(last.Position.Steps) != 3 {
		t.Fatal("confused three receipts with three current recipients")
	}
	f.retain(t, last)
	f.setPair(t, beforeFallback)
	rejectRecovery(t, f.deliveryArgs(last.Digest), f.target)
}
