package feedsync

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Signing exists only in this synthetic local test double. Production
// receives public keys and signed, short-lived assertions.
type leaseFixture struct {
	dir, state string
	root, key  ed25519.PrivateKey
	reg        enrollment
	active     authority
	grant      lease
}

func keyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func signForTest[T any](t *testing.T, value T, private ed25519.PrivateKey) signed[T] {
	t.Helper()
	body, err := evidence.CanonicalValue(value)
	if err != nil {
		t.Fatal(err)
	}
	return signed[T]{Body: value, Signature: ed25519.Sign(private, body)}
}

func testDigest(t *testing.T, value any) string {
	t.Helper()
	hash, err := evidence.HashValue(value)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func fixedContract(raw []byte) func() ([]byte, error) {
	return func() ([]byte, error) { return raw, nil }
}

func (f *leaseFixture) write(t *testing.T, name string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, name), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func (f *leaseFixture) issue(t *testing.T) {
	t.Helper()
	f.active.Enrollment = testDigest(t, f.reg)
	f.grant.Enrollment = f.active.Enrollment
	f.grant.Generation = f.active.Generation
	f.grant.Version = f.active.KeyVersion
	f.active.Permit = ""
	if f.active.Active {
		f.active.Permit = testDigest(t, f.grant)
	}
	f.write(t, "enrollment.json", mustRaw(t, f.reg))
	f.write(t, "current.json", mustRaw(t, signForTest(t, f.active, f.root)))
	f.write(t, "lease.json", mustRaw(t, signForTest(t, f.grant, f.key)))
}

func newLeaseFixture(t *testing.T) *leaseFixture {
	t.Helper()
	in := sampleInput(t, "default")
	pub, root := keyPair(t)
	key, secret := keyPair(t)
	now := time.Now().UTC().Truncate(time.Second)
	f := &leaseFixture{dir: t.TempDir(), state: t.TempDir(), root: root, key: secret,
		reg: enrollment{Schema: enrollmentSchema, Mode: synthetic, Scope: in.Scope, Connector: in.Connector, Contract: testDigest(t, in.Contract),
			Workload: "workload:synthetic-receiver", KeyRef: "key:stable-reference", BrokerKey: pub},
		active: authority{Schema: authoritySchema, Generation: 1, KeyVersion: 1, Key: key, Active: true},
		grant:  lease{Schema: leaseSchema, Action: "ingress.receive", From: now.Add(-time.Minute), Until: now.Add(3 * time.Minute)}}
	f.issue(t)
	return f
}

func (f *leaseFixture) rotate(t *testing.T) {
	t.Helper()
	f.active.Generation++
	f.active.KeyVersion++
	f.active.Key, f.key = keyPair(t)
	f.issue(t)
}

func (f *leaseFixture) verifyPrivate(t *testing.T, raw []byte) {
	t.Helper()
	for _, val := range []string{f.dir, f.state, f.reg.Workload, f.reg.KeyRef, base64.StdEncoding.EncodeToString(f.root),
		base64.StdEncoding.EncodeToString(f.key), base64.StdEncoding.EncodeToString(f.active.Key),
		"broker_public_key", "valid_until", "signature", "lease.json", "injected-private-value"} {
		if bytes.Contains(raw, []byte(val)) {
			t.Fatal("broker content leaked into state, report or diagnostics")
		}
	}
}

func (f *leaseFixture) receive(t *testing.T, in Input, delivery string, status bool, want string) []byte {
	t.Helper()
	root, err := os.OpenRoot(f.state)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var out bytes.Buffer
	e, err := ReceiveProtected(root, fixedContract(mustRaw(t, in.Contract)), part(t, delivery, "delivery"), in.At, in.KnownAt, f.dir, status, &out)
	if e.Outcome != want || (want == "reported") != (err == nil) || (err == nil) != (out.Len() != 0) {
		t.Fatalf("expected %s, got %s with %d bytes, %v", want, e.Outcome, out.Len(), err)
	}
	if e.At.IsZero() || (e.Action == "ingress.status") != status {
		t.Fatal("missing access metadata")
	}
	f.verifyPrivate(t, mustRaw(t, e))
	f.verifyPrivate(t, out.Bytes())
	if err != nil {
		f.verifyPrivate(t, []byte(err.Error()))
	}
	return out.Bytes()
}

func (f *leaseFixture) journal(t *testing.T) journal {
	t.Helper()
	root, err := os.OpenRoot(f.state)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	j, err := loadJournal(root, true)
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= j.last.Frame.Sequence; n++ {
		data, err := readFrame(root, frameName(n), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		f.verifyPrivate(t, data)
	}
	return j
}

func TestProtectedRotationRestartAndWithdrawal(t *testing.T) {
	f := newLeaseFixture(t)
	in := sampleInput(t, "complete")
	var first Report
	if json.Unmarshal(f.receive(t, in, "interrupted", false, "reported"), &first) != nil || first.State != "partial" ||
		first.Summary.PendingPages != 1 || first.Sources[1].Cursor != "external-c1" {
		t.Fatal("missing buffered page")
	}
	initial := f.journal(t)
	if initial.last.Frame.Sequence != 2 || len(initial.receipts) != 7 || !initial.last.Frame.Workload.Active {
		t.Fatal("unexpected initial authorization or data")
	}
	prev := *f
	f.rotate(t)
	f.write(t, "lease.json", mustRaw(t, signForTest(t, prev.grant, prev.key)))
	f.receive(t, in, "resume", false, "denied")
	rotated := f.journal(t)
	if rotated.last.Frame.Workload.Version != 2 || len(rotated.receipts) != 7 || !rotated.last.Frame.samePosition(initial.last.Frame) {
		t.Fatal("rotation was not pinned independently of the invalid lease")
	}
	prev.issue(t)
	f.receive(t, in, "resume", false, "denied")
	f.issue(t)
	full := f.receive(t, in, "resume", false, "reported")
	var report Report
	if json.Unmarshal(full, &report) != nil || !reflect.DeepEqual(report, project(t, "complete")) {
		t.Fatal("resumed result diverged from full replay")
	}
	if _, err := syncOnce(t, f.state, in, part(t, "status", "delivery")); !errors.Is(err, errWorkloadDenied) {
		t.Fatal("ordinary mode accepted a protected journal")
	}
	f.active.Generation++
	f.grant.Action = "ingress.status"
	f.issue(t)
	f.receive(t, in, "status", false, "denied")
	f.receive(t, in, "resume", true, "denied")
	f.receive(t, sampleInput(t, "default"), "status", true, "ingest_failed")
	if !bytes.Equal(full, f.receive(t, in, "status", true, "reported")) {
		t.Fatal("read-only status changed report")
	}
	baseline := f.journal(t)
	prev = *f
	f.active.Generation++
	f.active.Active = false
	f.issue(t)
	f.receive(t, in, "status", true, "withdrawn")
	stopped := f.journal(t)
	if stopped.last.Frame.Workload.Active || len(stopped.receipts) != 8 || !stopped.last.Frame.samePosition(baseline.last.Frame) {
		t.Fatal("workload withdrawal changed source state")
	}
	prev.issue(t)
	f.receive(t, in, "status", true, "denied")
	f.active.Active = true
	f.active.Generation++
	f.issue(t)
	if !bytes.Equal(full, f.receive(t, in, "status", true, "reported")) {
		t.Fatal("rollback of active permission changed evidence")
	}
	t.Log("7 pages buffered, old lease denied, 1 resumed, 8 match replay, retirement survives restart")
}

func TestProtectedKeepsGrantBoundariesSeparate(t *testing.T) {
	f := newLeaseFixture(t)
	in := sampleInput(t, "default")
	f.receive(t, in, "default", false, "reported")
	revoked := sampleInput(t, "revoked")
	var out Report
	raw := f.receive(t, revoked, "revoked", false, "reported")
	if json.Unmarshal(raw, &out) != nil || out.State != "blocked" || out.Summary.NeedsEvidence != 5 || len(out.Leads) != 0 {
		t.Fatal("workload allowed use of a revoked source")
	}
	f.rotate(t)
	in.KnownAt = revoked.KnownAt
	f.receive(t, in, "status", false, "ingest_failed")
	if !bytes.Equal(raw, f.receive(t, revoked, "status", false, "reported")) {
		t.Fatal("new lease restored a revoked source")
	}
	plain := t.TempDir()
	runOnce(t, plain, "default")
	f.state = plain
	f.receive(t, in, "status", false, "denied")
}

func TestProtectedReceiverChecks(t *testing.T) {
	f := newLeaseFixture(t)
	in := sampleInput(t, "complete")
	f.receive(t, in, "interrupted", false, "reported")
	started := f.journal(t)
	for label, change := range map[string]func(*leaseFixture){
		"tenant":                  func(q *leaseFixture) { q.reg.Scope.TenantID = "other" },
		"region":                  func(q *leaseFixture) { q.reg.Scope.Region = "other" },
		"environment":             func(q *leaseFixture) { q.reg.Scope.Environment = "other" },
		"connector":               func(q *leaseFixture) { q.reg.Connector = "other" },
		"registration":            func(q *leaseFixture) { q.reg.Contract = testDigest(t, "other") },
		"workload":                func(q *leaseFixture) { q.reg.Workload = "someone-else" },
		"reference":               func(q *leaseFixture) { q.reg.KeyRef = "other-ref" },
		"broker":                  func(q *leaseFixture) { q.reg.BrokerKey, q.root = keyPair(t) },
		"same-version-key-change": func(q *leaseFixture) { q.active.Key, q.key = keyPair(t); q.active.Generation++ },
		"version-only":            func(q *leaseFixture) { q.active.KeyVersion++; q.active.Generation++ },
		"version-zero":            func(q *leaseFixture) { q.active.KeyVersion = 0 },
		"generation-zero":         func(q *leaseFixture) { q.active.Generation = 0 },
		"same-generation":         func(q *leaseFixture) { q.active.Active = false },
		"wrong-signature":         func(q *leaseFixture) { _, q.key = keyPair(t) },
		"short-key":               func(q *leaseFixture) { q.active.Key = q.active.Key[:12] },
		"trust-key":               func(q *leaseFixture) { q.reg.BrokerKey = q.reg.BrokerKey[:10] },
		"time-window":             func(q *leaseFixture) { q.grant.Until = q.grant.From },
		"long-window":             func(q *leaseFixture) { q.grant.Until = q.grant.From.Add(maxLifetime + time.Nanosecond) },
		"wrong-operation":         func(q *leaseFixture) { q.grant.Action = "ingress.status" },
		"other-directory":         func(q *leaseFixture) { q.dir = t.TempDir() },
	} {
		t.Run(label, func(t *testing.T) {
			q := *f
			change(&q)
			q.issue(t)
			q.receive(t, in, "resume", false, "denied")
		})
	}
	for _, name := range []string{"enrollment.json", "current.json", "lease.json"} {
		t.Run(name, func(t *testing.T) {
			f.issue(t)
			original, err := os.ReadFile(filepath.Join(f.dir, name))
			if err != nil {
				t.Fatal(err)
			}
			f.write(t, name, append([]byte(`{"extra":"injected-private-value",`), original[1:]...))
			f.receive(t, in, "resume", false, "denied")
			f.write(t, name, bytes.Repeat([]byte("x"), maxBrokerDocument+1))
			f.receive(t, in, "resume", false, "unavailable")
			if err := os.Remove(filepath.Join(f.dir, name)); err != nil {
				t.Fatal(err)
			}
			f.receive(t, in, "resume", false, "unavailable")
		})
	}
	for _, future := range []bool{false, true} {
		q := *f
		q.state = t.TempDir()
		if future {
			q.grant.From = time.Now().UTC().Add(time.Minute)
		} else {
			q.grant.Until = time.Now().UTC().Add(-time.Second)
		}
		q.issue(t)
		q.receive(t, in, "resume", false, "expired")
	}
	f.issue(t)
	if got := f.journal(t); got.last.Digest != started.last.Digest || len(got.receipts) != 7 {
		t.Fatal("authorization errors changed the input prefix")
	}
	// Historical assessment time and externally supplied pages cannot choose
	// the live authorization or smuggle a workload into the receiver.
	root, err := os.OpenRoot(f.state)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, extra := range []string{"lease", "binding", "broker", "workload", "current", "time", "action"} {
		page := part(t, "resume", "delivery")
		payload := append([]byte(`{"`+extra+`":"injected-private-value",`), page[1:]...)
		var dst bytes.Buffer
		outcome, err := ReceiveProtected(root, fixedContract(mustRaw(t, in.Contract)), payload, in.At, in.KnownAt, f.dir, false, &dst)
		if err == nil || outcome.Outcome != "ingest_failed" || dst.Len() != 0 {
			t.Fatalf("accepted %s from sender", extra)
		}
	}
}

func TestWorkloadRecheckOnPublication(t *testing.T) {
	for _, point := range []string{"expired", "revoked", "released", "renewed", "failed"} {
		t.Run(point, func(t *testing.T) {
			f := newLeaseFixture(t)
			in := sampleInput(t, "complete")
			f.receive(t, in, "interrupted", false, "reported")
			first := f.journal(t)
			root, err := os.OpenRoot(f.state)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			var reads int
			g := workloadGate{path: f.dir, readContract: fixedContract(mustRaw(t, in.Contract)), now: func() time.Time {
				reads++
				if reads == 3 {
					switch point {
					case "expired":
						return f.grant.Until
					case "revoked":
						f.active.Generation++
						f.active.Active = false
						f.issue(t)
					case "renewed":
						f.active.Generation++
						f.grant.From = f.grant.From.Add(time.Second)
						f.issue(t)
					case "failed":
						f.write(t, "current.json", nil)
					}
				}
				if point == "released" && reads == 5 {
					f.active.Generation++
					f.active.Active = false
					f.issue(t)
				}
				return time.Now()
			}}
			var out bytes.Buffer
			err = g.receive(root, part(t, "resume", "delivery"), in.At, in.KnownAt, &out)
			if err == nil || out.Len() != 0 {
				t.Fatal("changed authority released a protected report")
			}
			got := f.journal(t)
			if point == "released" {
				if len(got.receipts) != 8 || got.last.Frame.Workload.Active {
					t.Fatal("failed to retain withdrawal observed between commit and output")
				}
			} else if len(got.receipts) != 7 || !got.last.Frame.samePosition(first.last.Frame) {
				t.Fatal("protected cursor changed before authorization")
			}
			files, err := os.ReadDir(f.state)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range files {
				if strings.HasPrefix(entry.Name(), stagePrefix) {
					t.Fatal("staged data retained")
				}
			}
		})
	}
}

type shortWriter struct{}

func (shortWriter) Write(_ []byte) (int, error) { return 0, io.ErrShortWrite }

func TestProtectedConcurrentReplay(t *testing.T) {
	f := newLeaseFixture(t)
	root, err := os.OpenRoot(f.state)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	in := sampleInput(t, "complete")
	f.receive(t, in, "interrupted", false, "reported")
	contract, delivery := mustRaw(t, in.Contract), part(t, "resume", "delivery")
	var group sync.WaitGroup
	var trials [6]struct {
		outcome WorkloadEvent
		raw     bytes.Buffer
		err     error
	}
	for i := range trials {
		group.Go(func() {
			x := &trials[i]
			x.outcome, x.err = ReceiveProtected(root, fixedContract(contract), delivery, in.At, in.KnownAt, f.dir, false, &x.raw)
		})
	}
	group.Wait()
	winners := 0
	for i := range trials {
		x := &trials[i]
		if x.err != nil {
			if x.raw.Len() != 0 {
				t.Fatal("failed writer reported completion")
			}
			continue
		}
		var r Report
		if x.outcome.Outcome != "reported" || json.Unmarshal(x.raw.Bytes(), &r) != nil || r.State != "complete" {
			t.Fatal("racing reader reported partial data")
		}
		if r.Summary.Duplicates == 0 {
			winners++
		}
	}
	j := f.journal(t)
	if winners != 1 || len(j.receipts) != 8 || j.last.Frame.Sequence != 3 {
		t.Fatal("concurrent replay duplicated a page")
	}
	event, err := ReceiveProtected(root, fixedContract(contract), delivery, in.At, in.KnownAt, f.dir, false, shortWriter{})
	if !errors.Is(err, errWorkloadOutput) || event.Outcome != "output_failed" {
		t.Fatal("output failure lost")
	}
	if f.journal(t).last.Digest != j.last.Digest {
		t.Fatal("duplicate created a new receipt")
	}
}

func TestProtectedContractBeforeCommitAndRelease(t *testing.T) {
	for _, replaceAt := range []int{2, 3, 4} {
		f := newLeaseFixture(t)
		in := sampleInput(t, "complete")
		f.receive(t, in, "interrupted", false, "reported")
		root, err := os.OpenRoot(f.state)
		if err != nil {
			t.Fatal(err)
		}
		var reads int
		read := func() ([]byte, error) {
			reads++
			if reads >= replaceAt {
				return []byte("injected-private-value"), nil
			}
			return mustRaw(t, in.Contract), nil
		}
		var dst bytes.Buffer
		event, err := ReceiveProtected(root, read, part(t, "resume", "delivery"), in.At, in.KnownAt, f.dir, false, &dst)
		if closeErr := root.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if !errors.Is(err, errWorkloadChanged) || dst.Len() != 0 || event.Outcome != "changed" {
			t.Fatal("changed contract did not stop publication")
		}
		j := f.journal(t)
		if (replaceAt == 4 && len(j.receipts) != 8) || (replaceAt < 4 && len(j.receipts) != 7) {
			t.Fatal("unexpected commit after a changed contract")
		}
	}
}

func TestProtectedAuthorityJournal(t *testing.T) {
	f := newLeaseFixture(t)
	in := sampleInput(t, "default")
	f.receive(t, in, "default", false, "reported")
	f.rotate(t)
	f.receive(t, in, "status", false, "reported")
	j := f.journal(t)
	if len(j.receipts) != 4 || j.last.Frame.Sequence != 3 {
		t.Fatal("wrong receipt count after rotation")
	}
	// A valid digest alone cannot turn an authorization transition into a
	// delivery, drop protection, or revive its predecessor.
	for label, change := range map[string]func(*frame){
		"clock":             func(v *frame) { v.KnownAt = v.KnownAt.Add(time.Second) },
		"revocation":        func(v *frame) { v.Revocations[0] = revocation{RevokedAt: in.At, KnownAt: in.KnownAt} },
		"data":              func(v *frame) { v.Pages = append(v.Pages, in.Pages[0].Page) },
		"missing-authority": func(v *frame) { v.Workload = nil },
		"mixed-mode":        func(v *frame) { v.Schema = frameSchema; v.Workload = nil },
		"replayed-version":  func(v *frame) { v.Workload.Generation = 1 },
		"changed-reference": func(v *frame) { v.Workload.Binding = testDigest(t, "other") },
	} {
		t.Run(label, func(t *testing.T) {
			w := *j.last.Frame.Workload
			bad := j.last
			bad.Frame.Workload = &w
			change(&bad.Frame)
			bad.Digest = testDigest(t, bad.Frame)
			if err := os.WriteFile(filepath.Join(f.state, frameName(3)), mustRaw(t, bad), 0600); err != nil {
				t.Fatal(err)
			}
			f.receive(t, in, "status", false, "ingest_failed")
		})
	}
}

func TestProtectedAuthorityReserve(t *testing.T) {
	f := newLeaseFixture(t)
	in := sampleInput(t, "default")
	f.receive(t, in, "default", false, "reported")
	root, err := os.OpenRoot(f.state)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	j := f.journal(t)
	for _, space := range []bool{false, true} {
		test := j
		data := j.last.Frame
		data.Sequence++
		if space {
			test.bytes = ingest.MaxInputBytes - authorityReserve
		} else {
			data.Sequence = maxFrames
		}
		if err := test.publish(root, data, nil); err == nil {
			t.Fatal("protected receipt consumed the withdrawal reserve")
		}
	}
}

func TestProtectedLeaseRenewalAndTiming(t *testing.T) {
	f := newLeaseFixture(t)
	in := sampleInput(t, "complete")
	f.receive(t, in, "interrupted", false, "reported")
	prev := *f
	f.active.Generation++
	f.grant.Until = f.grant.Until.Add(-time.Second)
	f.issue(t)
	f.write(t, "lease.json", mustRaw(t, signForTest(t, prev.grant, prev.key)))
	f.receive(t, in, "resume", false, "denied")
	prev.issue(t)
	f.receive(t, in, "resume", false, "denied")
	f.issue(t)
	if j := f.journal(t); j.last.Frame.Workload.Generation != 2 || len(j.receipts) != 7 {
		t.Fatal("renewal permitted an old lease")
	}
	root, err := os.OpenRoot(f.state)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	g := workloadGate{path: f.dir, readContract: fixedContract(mustRaw(t, in.Contract)), now: func() time.Time { return f.grant.From }}
	if err := g.receive(root, part(t, "resume", "delivery"), in.At, in.KnownAt, io.Discard); err != nil {
		t.Fatal("inclusive start rejected", err)
	}
	g.now = func() time.Time { return f.grant.Until }
	if !errors.Is(g.recheck(), errWorkloadExpired) {
		t.Fatal("exclusive end accepted")
	}
}
