package dispatch

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

type drill struct {
	path     string
	material []byte
	host     *Failover
	choice   Nomination
	now      time.Time
	override Supervisor
}

func (d *drill) supervise() (Nomination, time.Time) {
	if d.override != nil {
		return d.override()
	}
	return d.choice, d.now
}

func (d *drill) nominate(worker string, term, grant uint64, at time.Time) {
	d.now = at
	d.choice = Nomination{Worker: worker, Grant: grant, Term: term, Healthy: true, From: at, Until: at.Add(30 * time.Second),
		Scope: Scope{TenantID: "example-enterprise", Region: "eu-demo", Scope: ingest.Scope{Environment: "prod-sim", Connector: "public-ingress"}}}
}

func newDrill(t *testing.T) *drill {
	t.Helper()
	d := &drill{path: filepath.Join(t.TempDir(), "exercise.db"), material: sample(t)}
	d.nominate("worker-a", 1, 1, wall)
	f, err := CreateFailover(d.path, d.material, d.supervise)
	if err != nil {
		t.Fatal(err)
	}
	d.host = f
	t.Cleanup(func() {
		if err := d.host.Close(); err != nil {
			t.Error(err)
		}
	})
	return d
}

func (d *drill) acquire(t *testing.T) (*Worker, Handoff) {
	t.Helper()
	w, h, err := d.host.Acquire(d.choice.Worker)
	if err != nil {
		t.Fatal(err)
	}
	return w, h
}

func (d *drill) restart(t *testing.T) {
	t.Helper()
	if err := d.host.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFailover(d.path, d.material, d.supervise)
	if err != nil {
		t.Fatal(err)
	}
	d.host = f
	if _, _, err := d.host.Acquire(d.choice.Worker); !errors.Is(err, errFenced) {
		t.Fatalf("reused a previous term after restart: %v", err)
	}
}

func deliver(t *testing.T, w *Worker, c Command) Snapshot {
	t.Helper()
	s, err := w.Apply(c)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func reconcile(t *testing.T, w *Worker) Handoff {
	t.Helper()
	h, err := w.Reconcile()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestFailoverHandoffAndLostReply(t *testing.T) {
	d := newDrill(t)
	plain := openEngine(t, filepath.Join(t.TempDir(), "plain.db"), d.material)
	first := Command{Action: "manual", RequestID: "manual-1"}
	start := time.Now()
	want := command(t, plain, first, wall)
	base := time.Since(start)
	a, initial := d.acquire(t)
	inFlight, err := a.Prepare(first)
	if err != nil {
		t.Fatal(err)
	}
	wait := make(chan struct{})
	stale := make(chan error, 1)
	go func() {
		<-wait
		_, err := inFlight.Commit()
		stale <- err
	}()
	d.nominate("worker-b", 2, 1, wall.Add(3*time.Second))
	start = time.Now()
	b, h, err := d.host.Acquire("worker-b")
	close(wait)
	if err != nil {
		t.Fatal(err)
	}
	if h.Pending.RequestID != first.RequestID || h.Pending.StartedTerm != 1 || h.Pending.StartedBy != "worker-a" ||
		h.Checkpoint != initial.Checkpoint || h.Snapshot.Round != 0 || len(h.Snapshot.Reports) != 0 {
		t.Fatal("handoff failed to distinguish pending and published work")
	}
	got := deliver(t, b, first)
	handoff := time.Since(start)
	if err := <-stale; !errors.Is(err, errFenced) || !reflect.DeepEqual(got, want) {
		t.Fatalf("superseded leader or task set differs: %v", err)
	}
	committed := reconcile(t, b)
	if committed.Pending.Serial != 0 || committed.Last.StartedTerm != 1 || committed.Last.CompletedTerm != 2 ||
		committed.Last.CompletedBy != "worker-b" || committed.Checkpoint.Tasks == initial.Checkpoint.Tasks ||
		committed.Checkpoint.Requests == initial.Checkpoint.Requests || committed.Checkpoint.Cutoffs != initial.Checkpoint.Cutoffs {
		t.Fatal("missing commitment or source checkpoint")
	}
	cmd, ok := ExampleReceipt(got)
	if !ok {
		t.Fatal("missing real dispatch receipt")
	}
	cmd.RequestID = "receipt-1"
	want = command(t, plain, cmd, d.now)
	// The transport sees a committed delivery. The caller has not received
	// the reply when another participant takes over.
	sent := make(chan struct{})
	reply := make(chan error, 1)
	start = time.Now()
	go func() {
		_, err := b.Apply(cmd)
		reply <- err
		close(sent)
	}()
	<-sent
	healthy := time.Since(start)
	d.nominate("worker-a", 3, 1, wall.Add(4*time.Second))
	start = time.Now()
	current, recovered := d.acquire(t)
	if recovered.Pending.Serial != 0 || recovered.Last.RequestID != cmd.RequestID || recovered.Last.CompletedTerm != 2 ||
		recovered.Checkpoint.Sequence != uint64(len(want.Events)) || !reflect.DeepEqual(recovered.Snapshot, want) {
		t.Fatal("lost response was confused with an uncommitted attempt")
	}
	got = deliver(t, current, cmd)
	lost := time.Since(start)
	if err := <-reply; err != nil || !reflect.DeepEqual(got, want) || count(got.Events, "receipt_accepted") != 1 ||
		len(got.Reports) != 2 || got.Coverage.Verified != 5 || !reflect.DeepEqual(recovered, reconcile(t, current)) {
		t.Fatalf("lost response duplicated or changed a report: %v", err)
	}
	if _, err := b.Apply(cmd); !errors.Is(err, errFenced) {
		t.Fatal("old term replay returned a snapshot")
	}
	conflict := cmd
	conflict.Reason = "different"
	if _, err := current.Apply(conflict); err == nil {
		t.Fatal("mutated retry accepted")
	}
	cmd.RequestID = "receipt-2"
	if got := deliver(t, current, cmd); !reflect.DeepEqual(got, want) {
		t.Fatal("duplicate receipt changed state")
	}
	after := reconcile(t, current).Checkpoint
	if after.State != recovered.Checkpoint.State || after.Events != recovered.Checkpoint.Events ||
		after.Requests == recovered.Checkpoint.Requests {
		t.Fatal("no-op receipt must reserve only its key")
	}
	t.Logf("plain manual=%s pending takeover+manual=%s healthy receipt=%s lost reply takeover+retry=%s tasks=%d events=%d receipts=1",
		base, handoff, healthy, lost, len(got.Tasks), recovered.Checkpoint.Sequence)
}

func TestFailoverPeriodicRestartAndExit(t *testing.T) {
	d := newDrill(t)
	plain := openEngine(t, filepath.Join(t.TempDir(), "plain.db"), d.material)
	a, _ := d.acquire(t)
	start := Command{Action: "enable", RequestID: "schedule-1", IntervalSeconds: 1}
	if !reflect.DeepEqual(deliver(t, a, start), command(t, plain, start, d.now)) {
		t.Fatal("enable differs")
	}
	if _, err := a.PrepareTick("early"); err == nil {
		t.Fatal("early window accepted")
	}
	d.now = wall.Add(2 * time.Second)
	if _, err := a.PrepareTick("due-1"); err != nil {
		t.Fatal(err)
	}
	before := reconcile(t, a)
	if err := a.Release(); err != nil {
		t.Fatal(err)
	}
	if err := d.host.Exit(); err == nil {
		t.Fatal("exit discarded an active schedule")
	}
	at := time.Now()
	d.restart(t)
	d.nominate("worker-b", 2, 1, wall.Add(4*time.Second))
	b, h := d.acquire(t)
	if !reflect.DeepEqual(before, h) || h.Pending.RequestID != "due-1" {
		t.Fatal("pending windows lost")
	}
	if _, err := b.Apply(Command{Action: "manual", RequestID: "other"}); err == nil {
		t.Fatal("skipped pending work")
	}
	if _, err := b.Apply(Command{Action: "manual", RequestID: "due-1"}); err == nil {
		t.Fatal("changed pending work")
	}
	p, err := b.PrepareTick("due-1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.Commit()
	pending := time.Since(at)
	want := tick(t, plain, wall.Add(2*time.Second))
	if err != nil || !reflect.DeepEqual(got, want) || got.Round != 3 {
		t.Fatalf("timer issue: %v", err)
	}
	at = time.Now()
	d.restart(t)
	d.nominate("worker-a", 3, 1, d.now)
	a, h = d.acquire(t)
	p, err = a.PrepareTick("due-1")
	if err != nil {
		t.Fatal(err)
	}
	got, err = p.Commit()
	retry := time.Since(at)
	if err != nil || h.Last.RequestID != "due-1" || !reflect.DeepEqual(got, want) {
		t.Fatalf("redelivered window: %v", err)
	}
	p, err = a.PrepareTick("due-2")
	if err != nil {
		t.Fatal(err)
	}
	got, err = p.Commit()
	if err != nil || !reflect.DeepEqual(got, tick(t, plain, d.now)) || got.Round != 5 {
		t.Fatalf("missed due windows: %v", err)
	}
	if err := a.Release(); err != nil {
		t.Fatal(err)
	}
	if err := d.host.Exit(); err == nil {
		t.Fatal("exit with enabled timer")
	}
	d.nominate("worker-b", 4, 1, d.now)
	b, _ = d.acquire(t)
	pause := Command{Action: "pause", RequestID: "pause-1"}
	want = command(t, plain, pause, d.now)
	if !reflect.DeepEqual(deliver(t, b, pause), want) {
		t.Fatal("pause altered tasks")
	}
	d.restart(t)
	d.nominate("worker-a", 5, 1, wall.Add(time.Minute))
	a, h = d.acquire(t)
	if h.Snapshot.Enabled || !h.Snapshot.NextAt.IsZero() {
		t.Fatal("takeover restarted a paused timer")
	}
	if _, err := a.PrepareTick("new"); err == nil {
		t.Fatal("paused timer dispatched")
	}
	if err := d.host.Exit(); err == nil {
		t.Fatal("exit with live leader")
	}
	at = time.Now()
	if err := a.Release(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Reconcile(); !errors.Is(err, errFenced) {
		t.Fatal("released owner could still act")
	}
	if err := d.host.Exit(); err != nil {
		t.Fatal(err)
	}
	if err := d.host.Close(); err != nil {
		t.Fatal(err)
	}
	rolled := openEngine(t, d.path, d.material)
	replayed := command(t, rolled, pause, d.now)
	exit := time.Since(at)
	if !reflect.DeepEqual(replayed, want) || !reflect.DeepEqual(tick(t, rolled, d.now), want) {
		t.Fatal("rollback changed paused state")
	}
	log, err := rolled.History(0, 500)
	if err != nil || !reflect.DeepEqual(log, want.Events) {
		t.Fatal("journal changed during exit")
	}
	t.Logf("restart+pending windows=%s restart+retry=%s release+exit+open+retry=%s rounds=%d events=%d", pending, retry, exit, want.Round, len(log))
}

func TestFailoverEvidenceAndOrdinaryAccess(t *testing.T) {
	for _, fault := range []string{"absent", "changed", "anchor", "old-coordination", "journal", "request", "snapshot", "identity", "wrong-material"} {
		t.Run(fault, func(t *testing.T) {
			d := newDrill(t)
			if _, err := Attach(d.host.db, d.material, ""); err == nil {
				t.Fatal("uncoordinated host attached")
			}
			a, _ := d.acquire(t)
			var prior []byte
			if err := d.host.db.View(func(tx *bolt.Tx) error {
				prior = bytes.Clone(tx.Bucket(failoverBucket).Get(stateKey))
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			deliver(t, a, Command{Action: "manual", RequestID: "run-1"})
			if err := d.host.db.Update(func(tx *bolt.Tx) error {
				switch fault {
				case "absent":
					return tx.DeleteBucket(failoverBucket)
				case "changed":
					return tx.Bucket(failoverBucket).Put(stateKey, []byte("{}"))
				case "anchor":
					return tx.Bucket(metaBucket).Delete(failoverBucket)
				case "old-coordination":
					return tx.Bucket(failoverBucket).Put(stateKey, prior)
				case "journal":
					return tx.Bucket(journalBucket).Delete(sequenceKey(1))
				case "request":
					return tx.Bucket(requestBucket).Delete([]byte("run-1"))
				case "snapshot":
					return tx.Bucket(metaBucket).Delete(checksumKey)
				case "identity":
					return tx.Bucket(metaBucket).Put(identityKey, []byte(d.host.driver.identity))
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if fault != "wrong-material" {
				if _, err := a.Reconcile(); !errors.Is(err, errInconsistent) {
					t.Fatalf("accepted damaged evidence: %v", err)
				}
			}
			if err := d.host.Close(); err != nil {
				t.Fatal(err)
			}
			if f, err := Open(d.path, d.material); err == nil {
				_ = f.Close()
				t.Fatal("ordinary open bypassed coordination")
			}
			if f, err := CreateFailover(d.path, d.material, d.supervise); err == nil {
				_ = f.Close()
				t.Fatal("reinitialized an existing queue")
			}
			raw := d.material
			if fault == "wrong-material" {
				raw = bytes.ReplaceAll(raw, []byte("team-support-mcp"), []byte("changed-support-team"))
				if bytes.Equal(raw, d.material) {
					t.Fatal("unchanged fixture")
				}
			}
			if f, err := OpenFailover(d.path, raw, d.supervise); err == nil {
				_ = f.Close()
				t.Fatal("resumed with inconsistent evidence")
			}
		})
	}
}

func TestFailoverHealthyParityAndHistory(t *testing.T) {
	d := newDrill(t)
	a, _ := d.acquire(t)
	plain := openEngine(t, filepath.Join(t.TempDir(), "single.db"), d.material)
	start := Command{Action: "enable", RequestID: "enable-1", IntervalSeconds: 1}
	at := time.Now()
	want := command(t, plain, start, wall)
	ordinary := time.Since(at)
	at = time.Now()
	got := deliver(t, a, start)
	healthy := time.Since(at)
	if !reflect.DeepEqual(got, want) {
		t.Fatal("healthy dispatch differs")
	}
	for i, id := range []string{"eight", "sixteen", "twenty-four"} {
		d.now = wall.Add(time.Duration(8*(i+1)) * time.Second)
		p, err := a.PrepareTick(id)
		if err != nil {
			t.Fatal(err)
		}
		got, err = p.Commit()
		if err != nil || !reflect.DeepEqual(got, tick(t, plain, d.now)) {
			t.Fatalf("batch %d: %v", i, err)
		}
	}
	pause := Command{Action: "pause", RequestID: "pause-1"}
	if !reflect.DeepEqual(deliver(t, a, pause), command(t, plain, pause, d.now)) {
		t.Fatal("paused view differs")
	}
	h := reconcile(t, a)
	if h.Checkpoint.Sequence <= recentEvents || len(h.Snapshot.Events) != recentEvents {
		t.Fatal("did not cross the tail limit")
	}
	if err := a.Release(); err != nil {
		t.Fatal(err)
	}
	if err := d.host.Exit(); err != nil {
		t.Fatal(err)
	}
	if err := d.host.Close(); err != nil {
		t.Fatal(err)
	}
	rolled := openEngine(t, d.path, d.material)
	log, err := rolled.History(0, 500)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := plain.History(0, 500)
	if err != nil || !reflect.DeepEqual(log, ref) || !bytes.Equal(rolled.raw, plain.raw) || len(log) != int(h.Checkpoint.Sequence) {
		t.Fatal("full journal or queue bytes changed across rollback")
	}
	t.Logf("healthy initial enable single writer=%s supervised=%s verified rounds=%d events=%d", ordinary, healthy, h.Snapshot.Round, len(log))
}

func TestFailoverCannotEnrollPlainStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "single.db")
	empty := &drill{}
	if _, err := OpenFailover(path, sample(t), empty.supervise); err == nil {
		t.Fatal("missing state accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("restart created a replacement database")
	}
	plain := openEngine(t, path, sample(t))
	start := Command{Action: "manual", RequestID: "plain-1"}
	s := command(t, plain, start, wall)
	if err := plain.Close(); err != nil {
		t.Fatal(err)
	}
	d := &drill{}
	for _, open := range []func(string, []byte, Supervisor) (*Failover, error){CreateFailover, OpenFailover} {
		if f, err := open(path, sample(t), d.supervise); err == nil {
			_ = f.Close()
			t.Fatal("silently enrolled an existing queue")
		}
	}
	if got := command(t, openEngine(t, path, sample(t)), start, wall); !reflect.DeepEqual(got, s) {
		t.Fatal("ordinary replay changed")
	}
}
