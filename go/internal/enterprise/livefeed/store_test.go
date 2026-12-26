package livefeed

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

func TestRegistrationAndGrantRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authority.db")
	clock := func() time.Time { return fixed }
	cfg := fixture(fixed)
	s := openTest(t, path, cfg, clock)
	invoke(t, s, request("alpha", 1, body("alpha", 1)), 201, "accepted")
	invoke(t, s, request("beta", 1, body("beta", 1)), 201, "accepted")
	for i := range 3 {
		if err := s.Reload(cfg); err != nil {
			t.Fatal(err)
		}
		if got := view(t, s, 0); got.Generation != 3 || len(got.Batches) != 2 || got.Batches[0].Batch.Run.SourceID != "alpha" {
			t.Fatalf("changed at identical reload %d or receipt tie reordered", i)
		}
	}
	slices.Reverse(cfg.Grants)
	slices.Reverse(cfg.Policy.Sources)
	if err := s.Reload(cfg); err != nil || view(t, s, 0).Generation != 3 {
		t.Fatal("registration order had an effect")
	}

	changed := fixture(fixed)
	changed.Grants[0].Revoked = true
	if err := s.Reload(changed); err != errChanged {
		t.Fatalf("same-generation mutation: %v", err)
	}
	changed.Grants[0].Generation++
	if err := s.Reload(changed); err != nil {
		t.Fatal(err)
	}
	changed.Grants[0].Revoked = false
	changed.Policy.Sources[0].Scope.Connector = "wrong"
	if err := s.Reload(changed); err != errBinding {
		t.Fatalf("rebound source: %v", err)
	}
	// Caller mutations above must not alias the effective registration.
	if got := view(t, s, 0); got.Generation != 4 || got.Sources[0].Active || !got.Complete ||
		got.Sources[0].LastSequence != 1 || len(got.Batches) != 1 || got.Batches[0].Batch.Run.SourceID != "beta" {
		t.Fatal("revocation exposed history or lost source state")
	}
	if err := s.Reload(cfg); err != errStale {
		t.Fatalf("old grant restored: %v", err)
	}
	retry := func(seq, generation int, bearer string) *http.Request {
		r := request("alpha", seq, body("alpha", seq))
		r.Header.Set(GenerationHeader, strconv.Itoa(generation))
		r.Header.Set("Authorization", "Bearer "+bearer)
		return r
	}
	invoke(t, s, retry(1, 1, token("alpha")), 403, "stale_grant")
	invoke(t, s, retry(1, 2, token("alpha")), 403, "grant_revoked")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := open(path, cfg, clock); err != errStale {
		t.Fatalf("reopened with stale grants: %v", err)
	}
	revoked := fixture(fixed)
	revoked.Grants[0].Revoked = true
	revoked.Grants[0].Generation = 2
	s = openTest(t, path, revoked, clock)
	if got := view(t, s, 0); got.Sources[0].Active || got.Generation != 4 {
		t.Fatal("revocation not durable")
	}
	renewed := fixture(fixed)
	renewed.Grants[0].Generation = 3
	if err := s.Reload(renewed); err != errReuse {
		t.Fatalf("retired producer credential revived: %v", err)
	}
	renewed.Grants[0].TokenSHA256 = digest(token("replacement"))
	if err := s.Reload(renewed); err != nil {
		t.Fatal(err)
	}
	transfer := fixture(fixed)
	transfer.Grants[0] = renewed.Grants[0]
	transfer.Grants[1].Generation++
	transfer.Grants[1].TokenSHA256 = digest(token("alpha"))
	if err := s.Reload(transfer); err != errReuse {
		t.Fatalf("retired credential moved to other producer: %v", err)
	}
	invoke(t, s, retry(2, 3, token("alpha")), 401, "invalid_credentials")
	invoke(t, s, retry(1, 3, token("replacement")), 200, "replayed")
	invoke(t, s, retry(2, 3, token("replacement")), 201, "accepted")
	if got := view(t, s, 0); got.Generation != 6 || len(got.Batches) != 3 || got.Sources[0].LastSequence != 2 {
		t.Fatal("incorrect renewal or lost continuity")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Generation(t.Context()); err != errStorage {
		t.Fatal("generation served after close")
	}
	if _, err := s.Snapshot(t.Context(), 0); err != errStorage {
		t.Fatal("snapshot served after close")
	}
	invoke(t, s, request("alpha", 3, body("alpha", 3)), 503, "store_unavailable")
	if _, err := open(path, changed, clock); err != errBinding {
		t.Fatalf("opened different registration: %v", err)
	}
	if got := view(t, openTest(t, path, renewed, clock), 0); got.Generation != 6 || len(got.Batches) != 3 {
		t.Fatal("lost renewed state")
	}
}

func TestGrantClockEdges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edges.db")
	at := fixed.Add(-time.Second)
	clock := func() time.Time { return at }
	cfg := fixture(fixed)
	cfg.Grants[0].NotBefore = fixed
	cfg.Grants[0].ExpiresAt = fixed.Add(2 * time.Second)
	s := openTest(t, path, cfg, clock)
	req := func() *http.Request { return request("alpha", 1, body("alpha", 1)) }
	invoke(t, s, req(), 403, "grant_not_started")
	if snap := view(t, s, 0); snap.Sources[0].Active || snap.Generation != 1 {
		t.Fatal("premature activation")
	}
	at = fixed
	if snap := view(t, s, 0); !snap.Sources[0].Active || snap.Generation != 2 {
		t.Fatal("missed activation edge")
	}
	invoke(t, s, req(), 201, "accepted")
	if snap := view(t, s, 0); snap.Generation != 3 || len(snap.Batches) != 1 {
		t.Fatal("new generation missing")
	}
	at = cfg.Grants[0].ExpiresAt
	invoke(t, s, req(), 403, "grant_expired")
	if snap := view(t, s, 0); snap.Sources[0].Active || snap.Generation != 4 || len(snap.Batches) != 0 {
		t.Fatal("missed expiry edge")
	}
	if err := s.Reload(cfg); err != nil || view(t, s, 0).Generation != 4 {
		t.Fatal("noop reload changed clock generation")
	}
	invoke(t, s, request("beta", 1, body("beta", 1)), 201, "accepted")
	at = at.Add(-time.Nanosecond)
	if _, err := s.Generation(t.Context()); err != errClock {
		t.Fatal("generation rolled back")
	}
	if _, err := s.Snapshot(t.Context(), 0); err != errClock {
		t.Fatal("snapshot rolled back")
	}
	invoke(t, s, req(), 503, "receiver_clock_regressed")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := open(path, cfg, clock); err != errClock {
		t.Fatal("restart accepted time before last commit")
	}
	at = cfg.Grants[0].ExpiresAt
	if snap := view(t, openTest(t, path, cfg, clock), 0); snap.Generation != 5 || len(snap.Batches) != 1 {
		t.Fatal("expiry folded incorrectly")
	}
}

type rotatingBody struct {
	io.ReadCloser
	change func()
}

func (b *rotatingBody) Read(data []byte) (int, error) {
	if b.change != nil {
		b.change()
		b.change = nil
	}
	return b.ReadCloser.Read(data)
}

func TestAuthorityDuringDelivery(t *testing.T) {
	cfg := fixture(fixed)
	s := openTest(t, filepath.Join(t.TempDir(), "pending.db"), cfg, func() time.Time { return fixed })
	r := request("alpha", 3, body("alpha", 3))
	r.Body = &rotatingBody{ReadCloser: r.Body, change: func() {
		cfg.Grants[0].Generation++
		cfg.Grants[0].Revoked = true
		if err := s.Reload(cfg); err != nil {
			t.Fatal(err)
		}
	}}
	invoke(t, s, r, 403, "stale_grant")
	if snap := view(t, s, 0); snap.Generation != 2 || snap.Sources[0].Gap || len(snap.Batches) != 0 {
		t.Fatal("in-flight body wrote through revocation")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	invoke(t, s, request("beta", 1, body("beta", 1)).WithContext(canceled), 503, "store_unavailable")
	if _, err := s.Snapshot(canceled, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("snapshot after cancel: %v", err)
	}
	if _, err := s.Generation(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("generation after cancel: %v", err)
	}
	if _, err := s.Snapshot(t.Context(), -1); err != errLimit {
		t.Fatal("negative limit expanded")
	}
	if snap := view(t, s, 0); snap.Generation != 2 || len(snap.Batches) != 0 {
		t.Fatal("canceled publication")
	}
}

func TestIntakeRollbackAtFinalGate(t *testing.T) {
	// The fourth clock read during a request is the final publication gate,
	// after all tentative bbolt writes and before the transaction returns.
	for _, seq := range []int{1, 3} {
		cfg := fixture(fixed)
		cfg.Grants[0].ExpiresAt = fixed.Add(time.Second)
		calls := -1
		clock := func() time.Time {
			calls++
			if calls >= 4 {
				return cfg.Grants[0].ExpiresAt
			}
			return fixed
		}
		path := filepath.Join(t.TempDir(), "rollback.db")
		s := openTest(t, path, cfg, clock)
		invoke(t, s, request("alpha", seq, body("alpha", seq)), 403, "grant_expired")
		if err := s.db.View(func(tx *bolt.Tx) error {
			for _, bucket := range [][]byte{batches, receipts, runs, events} {
				if k, _ := tx.Bucket(bucket).Cursor().First(); k != nil {
					t.Fatalf("partial write in %s", bucket)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		cfg.Grants[0].Generation++
		cfg.Grants[0].ExpiresAt = fixed.Add(time.Hour)
		cfg.Grants[0].TokenSHA256 = digest(token("replacement"))
		s = openTest(t, path, cfg, func() time.Time { return fixed.Add(time.Minute) })
		if got := view(t, s, 0); got.Generation != 3 || len(got.Batches) != 0 || got.Sources[0].Gap {
			t.Fatal("tentative progress survived restart")
		}
		r := request("alpha", 1, body("alpha", 1))
		r.Header.Set(GenerationHeader, "2")
		r.Header.Set("Authorization", "Bearer "+token("replacement"))
		invoke(t, s, r, 201, "accepted")
	}
}

func TestInvalidRegistrationBeforeCreation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "untouched.db")
	for i, edit := range []func(*Config){
		func(c *Config) { c.Grants = nil },
		func(c *Config) { c.Grants[1].SourceID = c.Grants[0].SourceID },
		func(c *Config) { c.Grants[1].TokenSHA256 = c.Grants[0].TokenSHA256 },
		func(c *Config) { c.Grants[0].TokenSHA256 = strings.Repeat("0", 64) },
		func(c *Config) { c.Grants[0].TokenSHA256 = token("not-a-digest") },
		func(c *Config) { c.Grants[0].Generation = 0 },
		func(c *Config) { c.Grants[0].ExpiresAt = c.Grants[0].NotBefore },
		func(c *Config) { c.Policy.Sources[0].Schema = ingest.ReportSchema },
		func(c *Config) { c.Policy.Sources[0].Scope.Connector = "*" },
		func(c *Config) { c.Policy.Sources[0].ID = "unknown" },
		func(c *Config) { c.Policy.Region = "" },
		func(c *Config) { c.Policy.DataClass = "unknown" },
		func(c *Config) { c.Policy.Purpose = "risk_assessment" },
	} {
		cfg := fixture(fixed)
		edit(&cfg)
		if _, err := Open(path, cfg); err != errConfig {
			t.Fatalf("invalid configuration %d: %v", i, err)
		}
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("database created before registration")
	}
}
