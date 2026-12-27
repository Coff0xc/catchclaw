package runtimeconnector_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	rc "github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
)

const spoolToken = "synthetic-spool-receiver-token-123456789"

type spoolFixture struct {
	root  *os.Root
	path  string
	store *livefeed.Store
	conf  livefeed.Config
	setup rc.Delivery
}

func newSpool(t *testing.T, wrap func(http.Handler) http.Handler) *spoolFixture {
	t.Helper()
	f := &spoolFixture{path: t.TempDir()}
	var err error
	f.root, err = os.OpenRoot(f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.root.Close() })
	for _, dir := range []string{"registrations", "exports", "state", "credentials"} {
		if err := f.root.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.conf.Policy, err = ingest.ParsePolicy(raw(t, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(spoolToken))
	actual := time.Now().UTC()
	f.conf.Grants = []livefeed.Grant{{SourceID: "otel-tools", Generation: 1, TokenSHA256: hex.EncodeToString(hash[:]),
		NotBefore: actual.Add(-time.Hour), ExpiresAt: actual.Add(time.Hour)}}
	f.store, err = livefeed.Open(filepath.Join(t.TempDir(), "feed.db"), f.conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.store.Close() })
	handler := f.store.Handler()
	if wrap != nil {
		handler = wrap(handler)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	f.setup = rc.Delivery{Schema: rc.SpoolSchema, Endpoint: server.URL, SourceID: "otel-tools", Generation: 1,
		TokenFile: "credentials/source.token", PollMillis: 100}
	f.write(t, "policy.json", raw(t, "policy"))
	f.write(t, "credentials/source.token", []byte(spoolToken+"\r\n"))
	f.configure(t)
	return f
}

func (f *spoolFixture) write(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := f.root.WriteFile(filepath.FromSlash(name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *spoolFixture) configure(t *testing.T) {
	t.Helper()
	f.write(t, "delivery.json", encode(t, f.setup))
}

func batchFile(sequence uint64) string { return fmt.Sprintf("%020d.json", sequence) }

func (f *spoolFixture) publish(t *testing.T, sequence, revision uint64) {
	t.Helper()
	id := []byte(fmt.Sprintf("%032x", revision))
	base := []byte("0af7651916cd43dd8448eb211c80319c")
	for _, file := range []struct{ dir, fixture string }{{"registrations", "registration"}, {"exports", "traces.otlp"}} {
		data := bytes.ReplaceAll(raw(t, file.fixture), base, id)
		data = bytes.ReplaceAll(data, bytes.ToUpper(base), id)
		f.write(t, file.dir+"/"+batchFile(sequence), data)
	}
}

func (f *spoolFixture) open(t *testing.T) *rc.Spool {
	t.Helper()
	s, err := rc.OpenSpool(f.root, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func step(t *testing.T, s *rc.Spool, code string, next uint64, pending bool) rc.SpoolProgress {
	t.Helper()
	r, err := s.Step(t.Context())
	if err != nil || r.Code != code || r.NextSequence != next || r.Pending != pending {
		t.Fatalf("expected %s %d %v; observed %+v %v", code, next, pending, r, err)
	}
	return r
}

func TestSpoolArrivalAndRestart(t *testing.T) {
	f := newSpool(t, nil)
	f.publish(t, 1, 1)
	f.publish(t, 3, 3)
	s := f.open(t)
	step(t, s, "accepted", 2, false)
	step(t, s, "waiting_registration", 2, false)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = f.open(t)
	step(t, s, "waiting_registration", 2, false)
	f.write(t, "registrations/"+batchFile(2), bytes.ReplaceAll(raw(t, "registration"),
		[]byte("0af7651916cd43dd8448eb211c80319c"), []byte(fmt.Sprintf("%032x", 2))))
	step(t, s, "waiting_export", 2, false)
	f.publish(t, 2, 2)
	step(t, s, "accepted", 3, false)
	step(t, s, "accepted", 4, false)
	step(t, s, "waiting_registration", 4, false)
	snapshot, err := f.store.Snapshot(t.Context(), 4)
	if err != nil || !snapshot.Complete || len(snapshot.Batches) != 3 || snapshot.Sources[0].LastSequence != 3 {
		t.Fatal("receiver must contain each sequence exactly once")
	}
	for _, batch := range snapshot.Batches {
		if len(batch.Batch.Observations) != 2 || bytes.Contains(encode(t, batch), []byte("PRIVATE-FIXTURE")) ||
			bytes.Contains(encode(t, batch), []byte(spoolToken)) {
			t.Fatal("receiver contains private material or incorrect observations")
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := f.root.ReadFile("state/cursor.db")
	if err != nil || bytes.Contains(data, []byte(spoolToken)) || bytes.Contains(data, []byte("PRIVATE-FIXTURE")) {
		t.Fatal("cursor retained private input")
	}
}

func TestSpoolLostReceiptAndPendingMutation(t *testing.T) {
	var calls atomic.Int32
	var firstReceipt atomic.Value
	f := newSpool(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				result := httptest.NewRecorder()
				next.ServeHTTP(result, r)
				firstReceipt.Store(result.Body.String())
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	f.publish(t, 1, 1)
	s := f.open(t)
	step(t, s, "receiver_unavailable", 1, true)
	if receipt := firstReceipt.Load().(string); !strings.Contains(receipt, `"code":"accepted"`) {
		t.Fatal("synthetic receiver did not commit before losing acknowledgement")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = f.open(t)
	f.publish(t, 1, 9)
	step(t, s, "pending_projection_changed", 1, true)
	if calls.Load() != 1 {
		t.Fatal("changed pending projection was sent")
	}
	f.publish(t, 1, 1)
	replayed := step(t, s, "replayed", 2, false)
	snapshot, err := f.store.Snapshot(t.Context(), 4)
	if err != nil || len(snapshot.Batches) != 1 || snapshot.Sources[0].LastSequence != 1 ||
		!snapshot.Batches[0].Batch.Observations[0].IngestedAt.Equal(replayed.ReceivedAt) {
		t.Fatal("restart failed to recover exact receipt")
	}
}

func TestSpoolAuthorizationAndRotation(t *testing.T) {
	var calls atomic.Int32
	f := newSpool(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			next.ServeHTTP(w, r)
		})
	})
	f.publish(t, 1, 1)
	s := f.open(t)
	f.write(t, "credentials/source.token", []byte("short"))
	step(t, s, "credentials_unavailable", 1, false)
	if calls.Load() != 0 {
		t.Fatal("unusable local token caused a request")
	}
	f.write(t, "credentials/source.token", []byte(strings.Repeat("z", 40)))
	step(t, s, "receiver_denied", 1, true)
	f.write(t, "credentials/source.token", []byte(spoolToken))
	var registration rc.Registration
	data, err := f.root.ReadFile("registrations/" + batchFile(1))
	if err != nil || ingest.DecodeDocument(data, &registration) != nil {
		t.Fatal("invalid fixture")
	}
	registration.Revoked = true
	f.write(t, "registrations/"+batchFile(1), encode(t, registration))
	step(t, s, "registration_inactive", 1, true)
	if calls.Load() != 1 {
		t.Fatal("withdrawn registration caused a request")
	}
	f.publish(t, 1, 1)
	step(t, s, "accepted", 2, false)
	f.publish(t, 2, 2)
	f.conf.Grants[0].Generation = 2
	rotated := strings.Repeat("new-token-", 4)
	hash := sha256.Sum256([]byte(rotated))
	f.conf.Grants[0].TokenSHA256 = hex.EncodeToString(hash[:])
	if err := f.store.Reload(f.conf); err != nil {
		t.Fatal(err)
	}
	f.write(t, "credentials/source.token", []byte(rotated))
	f.setup.Generation = 2
	f.configure(t)
	step(t, s, "accepted", 3, false)
	f.setup.Generation = 1
	f.configure(t)
	step(t, s, "spool_binding_changed", 3, false)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := rc.OpenSpool(f.root, nil); err == nil {
		_ = other.Close()
		t.Fatal("rollback generation accepted on startup")
	}
}

func TestSpoolReceiverBoundaries(t *testing.T) {
	var external atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		external.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)
	var mode atomic.Int32
	f := newSpool(t, func(_ http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch mode.Load() {
			case 0:
				http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
			case 1:
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprint(w, `{"code":"accepted","sequence":2,"received_at":"2026-12-26T00:00:00Z"}`)
			case 2:
				w.WriteHeader(http.StatusConflict)
				_, _ = fmt.Fprint(w, `{"code":"sequence_gap","next_sequence":9}`)
			case 3:
				w.WriteHeader(http.StatusConflict)
				_, _ = fmt.Fprint(w, `{"code":"batch_conflict"}`)
			}
		})
	})
	f.publish(t, 1, 1)
	s := f.open(t)
	step(t, s, "receiver_receipt_invalid", 1, true)
	if external.Load() != 0 {
		t.Fatal("redirect escaped registered receiver")
	}
	mode.Store(1)
	step(t, s, "receiver_receipt_invalid", 1, true)
	mode.Store(2)
	step(t, s, "receiver_gap", 1, true)
	mode.Store(3)
	step(t, s, "receiver_conflict", 1, true)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"http://localhost:8080", "http://192.0.2.1:8080", "https://127.0.0.1:8080", target.URL,
		"http://127.0.0.1:8181/path", "http://user@127.0.0.1:8181"} {
		f.setup.Endpoint = endpoint
		f.configure(t)
		if candidate, err := rc.OpenSpool(f.root, nil); err == nil {
			_ = candidate.Close()
			t.Fatal("unregistered endpoint accepted")
		}
	}
}

func TestSpoolLocalFileBoundaries(t *testing.T) {
	f := newSpool(t, nil)
	s := f.open(t)
	if other, err := rc.OpenSpool(f.root, nil); err == nil {
		_ = other.Close()
		t.Fatal("concurrent cursor owner accepted")
	}
	f.publish(t, 1, 1)
	registration := "registrations/" + batchFile(1)
	if err := f.root.Remove(registration); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "policy.json"), filepath.Join(f.path, registration)); err == nil {
		step(t, s, "unavailable_spool_input", 1, false)
		if err := f.root.Remove(registration); err != nil {
			t.Fatal(err)
		}
	}
	f.publish(t, 1, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	f.write(t, "state/cursor.db", []byte("corrupt"))
	if other, err := rc.OpenSpool(f.root, nil); err == nil {
		_ = other.Close()
		t.Fatal("corrupted cursor reset silently")
	}
}
