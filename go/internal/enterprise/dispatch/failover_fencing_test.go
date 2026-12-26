package dispatch

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestFailoverNominationAndFinalCheck(t *testing.T) {
	d := newDrill(t)
	selected := d.choice
	for _, change := range []func(*Nomination){
		func(n *Nomination) { n.Healthy = false },
		func(n *Nomination) { n.Worker = "worker-b" },
		func(n *Nomination) { n.Scope.TenantID = "other" },
		func(n *Nomination) { n.Scope.Region = "other" },
		func(n *Nomination) { n.Scope.Environment = "other" },
		func(n *Nomination) { n.Scope.Connector = "other" },
		func(n *Nomination) { n.Grant++ },
		func(n *Nomination) { n.Term = 0 },
		func(n *Nomination) { n.From = n.From.Add(time.Second) },
		func(n *Nomination) { n.Until = n.From },
		func(n *Nomination) { n.Until = n.From.Add(time.Minute + 1) },
	} {
		d.choice = selected
		change(&d.choice)
		if _, _, err := d.host.Acquire("worker-a"); !errors.Is(err, errFenced) {
			t.Fatal("ineligible nomination")
		}
	}
	d.choice = selected
	reads := 0
	d.override = func() (Nomination, time.Time) {
		reads++
		n := selected
		n.Healthy = reads == 1
		return n, d.now
	}
	if _, h, err := d.host.Acquire("worker-a"); !errors.Is(err, errFenced) || !reflect.DeepEqual(h, Handoff{}) {
		t.Fatal("stale nomination acquired")
	}
	d.override = nil
	a, _ := d.acquire(t)
	if _, _, err := d.host.Acquire("worker-a"); !errors.Is(err, errFenced) {
		t.Fatal("duplicate term")
	}
	if _, err := a.Prepare(Command{Action: "manual"}); err == nil {
		t.Fatal("no request ID")
	}
	if _, err := a.Prepare(Command{Action: "unknown", RequestID: "invalid"}); err == nil {
		t.Fatal("bad command")
	}
	first := Command{Action: "manual", RequestID: "manual-1"}
	p, err := a.Prepare(first)
	if err != nil {
		t.Fatal(err)
	}
	pending := reconcile(t, a)
	for _, fault := range []string{"unhealthy", "authority-lost", "expired", "earlier-clock", "new-term", "new-grant", "changed-deadline"} {
		calls := 0
		d.override = func() (Nomination, time.Time) {
			calls++
			n, now := selected, d.now
			if calls > 1 {
				switch fault {
				case "unhealthy":
					n.Healthy = false
				case "authority-lost":
					n = Nomination{}
				case "expired":
					now = n.Until
				case "earlier-clock":
					now = now.Add(-time.Second)
				case "new-term":
					n.Term++
				case "new-grant":
					n.Grant++
				case "changed-deadline":
					n.Until = n.Until.Add(time.Second)
				}
			}
			return n, now
		}
		got, err := p.Commit()
		d.override = nil
		if calls != 2 || !errors.Is(err, errFenced) || len(got.Reports) != 0 || !reflect.DeepEqual(pending, reconcile(t, a)) {
			t.Fatalf("final check %s leaked a partial result: %v", fault, err)
		}
	}
	d.now = d.choice.Until
	start := time.Now()
	for range 100 {
		if _, err := p.Commit(); !errors.Is(err, errFenced) {
			t.Fatal("equality at lease end must fence")
		}
	}
	rejected := time.Since(start) / 100
	d.nominate("worker-b", 2, 1, d.now)
	b, h := d.acquire(t)
	if h.Pending != pending.Pending {
		t.Fatal("expired lease lost work")
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
	if err := d.host.Exit(); err == nil {
		t.Fatal("exit discarded a pending task")
	}
	d.nominate("worker-a", 3, 1, d.now)
	current, h := d.acquire(t)
	if _, err := a.Apply(first); !errors.Is(err, errFenced) {
		t.Fatal("same worker name revived old authority")
	}
	d.choice = selected
	d.now = wall
	if _, err := p.Commit(); !errors.Is(err, errFenced) {
		t.Fatal("supervisor rollback revived stale worker")
	}
	d.nominate("worker-a", 3, 1, wall.Add(30*time.Second))
	if err := current.Cancel(AttemptRecord{}); err == nil {
		t.Fatal("blind cancellation")
	}
	p, err = current.Prepare(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := current.Cancel(h.Pending); err != nil {
		t.Fatal(err)
	}
	replacement, err := current.Prepare(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Commit(); err == nil {
		t.Fatal("retired attempt reused")
	}
	if _, err := replacement.Commit(); err != nil {
		t.Fatal(err)
	}
	h = reconcile(t, current)
	if h.Snapshot.Round != 1 || h.Canceled != pending.Pending || h.Last.Serial <= h.Canceled.Serial {
		t.Fatal("incorrect cancellation accounting")
	}
	t.Logf("expired lease refusal mean of 100=%s rejected publication changes=7 committed rounds=1", rejected)
}

func TestFailoverTaskExpiryAndRevocation(t *testing.T) {
	d := newDrill(t)
	a, _ := d.acquire(t)
	first := Command{Action: "enable", RequestID: "enable-1"}
	s := deliver(t, a, first)
	receipt, ok := ExampleReceipt(s)
	if !ok {
		t.Fatal("no eligible task")
	}
	receipt.RequestID = "receipt-1"
	d.nominate("worker-b", 2, 1, wall.Add(receiptLifetime-time.Second))
	b, _ := d.acquire(t)
	p, err := b.Prepare(receipt)
	if err != nil {
		t.Fatal(err)
	}
	d.now = d.now.Add(time.Second)
	if _, err := p.Commit(); !errors.Is(err, errFenced) {
		t.Fatal("expired task published under a live lease")
	}
	d.nominate("worker-a", 3, 1, d.now)
	a, h := d.acquire(t)
	if _, err := a.Apply(receipt); err == nil {
		t.Fatal("handoff revived expired receipt")
	}
	if err := a.Cancel(h.Pending); err != nil {
		t.Fatal(err)
	}
	revoked := deliver(t, a, Command{Action: "revoke", RequestID: "stop-1"})
	if revoked.Authorized || revoked.Enabled || revoked.Grant != 2 || len(revoked.Reports)+len(revoked.Tasks) != 0 {
		t.Fatal("revocation leaked state")
	}
	if _, err := a.Reconcile(); !errors.Is(err, errFenced) {
		t.Fatal("stale grant still active")
	}
	d.restart(t)
	d.nominate("worker-b", 4, 1, d.now)
	if _, _, err := d.host.Acquire("worker-b"); !errors.Is(err, errFenced) {
		t.Fatal("old grant after restart")
	}
	d.choice.Grant = 2
	b, h = d.acquire(t)
	if !reflect.DeepEqual(h, Handoff{Snapshot: revoked}) {
		t.Fatal("handoff restored revoked data")
	}
	if _, err := b.Apply(first); err == nil {
		t.Fatal("revoked replay leaked state")
	}
	if _, err := b.PrepareTick("tick-1"); err == nil {
		t.Fatal("revoked timer fired")
	}
	resumed := deliver(t, b, Command{Action: "resume", RequestID: "renew-1"})
	if !resumed.Authorized || resumed.Enabled || resumed.Grant != 2 || resumed.Round != 2 {
		t.Fatal("resume changed authorization or timer semantics")
	}
	if _, err := b.Apply(receipt); err == nil {
		t.Fatal("old receipt accepted")
	}
	receipt.Receipt.Grant = 2
	if _, err := b.Apply(receipt); err == nil {
		t.Fatal("old task accepted with current grant")
	}
	revoked = deliver(t, b, Command{Action: "revoke", RequestID: "stop-2"})
	d.nominate("worker-a", 5, 3, d.now)
	a, _ = d.acquire(t)
	if err := a.Release(); err != nil {
		t.Fatal(err)
	}
	d.choice.Healthy = false
	if err := d.host.Exit(); !errors.Is(err, errFenced) {
		t.Fatal("exited under unhealthy host")
	}
	d.choice.Healthy = true
	if err := d.host.Exit(); err != nil {
		t.Fatal(err)
	}
	if err := d.host.Close(); err != nil {
		t.Fatal(err)
	}
	plain := openEngine(t, d.path, d.material)
	if !reflect.DeepEqual(view(t, plain), revoked) {
		t.Fatal("single-writer rollback undid revocation")
	}
}

func TestFailoverConcurrentRetries(t *testing.T) {
	d := newDrill(t)
	a, _ := d.acquire(t)
	request := Command{Action: "manual", RequestID: "manual-1"}
	errs := make(chan error, 8)
	for range cap(errs) {
		go func() {
			s, err := a.Apply(request)
			if err == nil && (s.Round != 1 || len(s.Tasks) != 5) {
				err = errors.New("duplicate round")
			}
			errs <- err
		}()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	h := reconcile(t, a)
	if h.Pending.Serial != 0 || h.Last.Serial != 1 || count(h.Snapshot.Events, "round_complete") != 1 {
		t.Fatal("concurrent replay duplicated work")
	}
}
