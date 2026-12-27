package runtimeconnector_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	rc "github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func newCatalogSpool(t *testing.T, name string, wrap func(http.Handler) http.Handler) (*spoolFixture, catalogFixture) {
	t.Helper()
	fixture := catalog(t, name)
	f := &spoolFixture{path: t.TempDir()}
	var err error
	f.root, err = os.OpenRoot(f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.root.Close() })
	for _, dir := range []string{"registrations", "exports", "credentials", "state"} {
		if err := f.root.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.conf.Policy = fixture.policy
	f.conf.Policy.Sources = []ingest.Source{fixture.reg.Source}
	hash := sha256.Sum256([]byte(spoolToken))
	actual := time.Now().UTC()
	f.conf.Grants = []livefeed.Grant{{SourceID: fixture.reg.Source.ID, Generation: 1, TokenSHA256: hex.EncodeToString(hash[:]),
		NotBefore: actual.Add(-time.Hour), ExpiresAt: actual.Add(time.Hour)}}
	f.store, err = livefeed.Open(filepath.Join(t.TempDir(), "catalog-feed.db"), f.conf)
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
	f.setup = rc.Delivery{Schema: rc.AssetSpoolSchema, Endpoint: server.URL, SourceID: fixture.reg.Source.ID, Generation: 1,
		TokenFile: "credentials/source.token", PollMillis: 100, CatalogFormat: fixture.reg.Format,
		TargetRef: fixture.reg.TargetRef, Namespace: fixture.reg.Namespace}
	f.write(t, "policy.json", encode(t, f.conf.Policy))
	f.write(t, "credentials/source.token", []byte(spoolToken+"\r\n"))
	f.configure(t)
	return f, fixture
}

func catalogSequence(f catalogFixture, sequence uint64) rc.AssetCatalogRegistration {
	r := f.reg
	r.Revision = fmt.Sprintf("asset-catalog-r%d", sequence)
	r.WindowStart = r.WindowStart.Add(time.Duration(sequence) * time.Minute)
	r.WindowEnd = r.WindowEnd.Add(time.Duration(sequence) * time.Minute)
	return r
}

func publishAssetCatalog(t *testing.T, f *spoolFixture, c catalogFixture, sequence uint64) rc.AssetCatalogRegistration {
	t.Helper()
	r := catalogSequence(c, sequence)
	f.write(t, "registrations/"+batchFile(sequence), encode(t, r))
	f.write(t, "exports/"+batchFile(sequence), c.raw)
	return r
}

func assetSpoolHealth(t *testing.T, s rc.SpoolProgress, format string, confirmed uint64, last time.Time) {
	t.Helper()
	h := s.CatalogHealth
	if h.CatalogFormat != format || h.ConfirmedBatches != confirmed || !h.LastConfirmedAt.Equal(last) {
		t.Fatalf("unexpected asset health: %+v", h)
	}
}

func TestCatalogSpoolArrivalAndRestart(t *testing.T) {
	for _, name := range []string{"kubernetes", "docker"} {
		t.Run(name, func(t *testing.T) {
			f, c := newCatalogSpool(t, name, nil)
			publishAssetCatalog(t, f, c, 3)
			s := f.open(t)
			assetSpoolHealth(t, step(t, s, "waiting_registration", 1, false), c.reg.Format, 0, time.Time{})
			publishAssetCatalog(t, f, c, 1)
			first := step(t, s, "accepted", 2, false)
			assetSpoolHealth(t, first, c.reg.Format, 1, first.ReceivedAt)
			assetSpoolHealth(t, step(t, s, "waiting_registration", 2, false), c.reg.Format, 1, first.ReceivedAt)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = f.open(t)
			assetSpoolHealth(t, step(t, s, "waiting_registration", 2, false), c.reg.Format, 1, first.ReceivedAt)
			f.write(t, "registrations/"+batchFile(2), encode(t, catalogSequence(c, 2)))
			assetSpoolHealth(t, step(t, s, "waiting_export", 2, false), c.reg.Format, 1, first.ReceivedAt)
			f.write(t, "exports/"+batchFile(2), c.raw)
			second := step(t, s, "accepted", 3, false)
			assetSpoolHealth(t, second, c.reg.Format, 2, second.ReceivedAt)
			third := step(t, s, "accepted", 4, false)
			assetSpoolHealth(t, third, c.reg.Format, 3, third.ReceivedAt)
			assetSpoolHealth(t, step(t, s, "waiting_registration", 4, false), c.reg.Format, 3, third.ReceivedAt)
			snapshot, err := f.store.Snapshot(t.Context(), 6)
			if err != nil || !snapshot.Complete || len(snapshot.Batches) != 3 || snapshot.Sources[0].LastSequence != 3 {
				t.Fatal("runtime did not preserve a contiguous catalog sequence")
			}
			seen := map[string]int{}
			for _, record := range snapshot.Batches {
				assets, err := assetgraph.ProjectBatch(record.Batch)
				if err != nil || len(assets) != 2 || bytes.Contains(encode(t, record), []byte("PRIVATE-FIXTURE")) {
					t.Fatal("receiver lost catalog assets or retained raw input")
				}
				for _, asset := range assets {
					seen[asset.AssetID]++
				}
			}
			if len(seen) != 2 {
				t.Fatal("asset identity changed across snapshots")
			}
			for _, count := range seen {
				if count != 3 {
					t.Fatal("asset observation history lost")
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			cursorRaw, err := f.root.ReadFile("state/cursor.db")
			if err != nil || bytes.Contains(cursorRaw, []byte(spoolToken)) || bytes.Contains(cursorRaw, []byte("PRIVATE-FIXTURE")) ||
				bytes.Contains(cursorRaw, []byte(c.reg.Bindings[0].UID)) || bytes.Contains(cursorRaw, []byte(c.reg.TargetRef)) {
				t.Fatal("cursor retained raw catalog metadata or credential")
			}
		})
	}
}

func TestCatalogSpoolAmbiguousDeliveryAndRotation(t *testing.T) {
	var calls atomic.Int32
	var firstReceipt atomic.Value
	f, c := newCatalogSpool(t, "kubernetes", func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch calls.Add(1) {
			case 1:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 2:
				result := httptest.NewRecorder()
				next.ServeHTTP(result, r)
				firstReceipt.Store(result.Body.String())
				// The real intake has committed, but its connection drops
				// before the worker receives any acknowledgement.
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
			default:
				next.ServeHTTP(w, r)
			}
		})
	})
	original := publishAssetCatalog(t, f, c, 1)
	s := f.open(t)
	assetSpoolHealth(t, step(t, s, "receiver_unavailable", 1, true), c.reg.Format, 0, time.Time{})
	assetSpoolHealth(t, step(t, s, "receiver_unavailable", 1, true), c.reg.Format, 0, time.Time{})
	if receipt := firstReceipt.Load().(string); !strings.Contains(receipt, `"code":"accepted"`) {
		t.Fatal("runtime failed to commit before losing acknowledgement")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = f.open(t)
	changed := original
	changed.Bindings = append([]rc.CatalogBinding(nil), original.Bindings...)
	changed.Bindings[0].Version = "different-registered-release"
	f.write(t, "registrations/"+batchFile(1), encode(t, changed))
	step(t, s, "pending_projection_changed", 1, true)
	withdrawn := original
	withdrawn.Revoked = true
	f.write(t, "registrations/"+batchFile(1), encode(t, withdrawn))
	step(t, s, "registration_inactive", 1, true)
	if calls.Load() != 2 {
		t.Fatal("changed or withdrawn pending projection reached the receiver")
	}
	f.write(t, "registrations/"+batchFile(1), encode(t, original))
	replayed := step(t, s, "replayed", 2, false)
	assetSpoolHealth(t, replayed, c.reg.Format, 1, replayed.ReceivedAt)
	var receipt livefeed.Receipt
	if json.Unmarshal([]byte(firstReceipt.Load().(string)), &receipt) != nil || !receipt.ReceivedAt.Equal(replayed.ReceivedAt) {
		t.Fatal("replay did not recover the original receipt")
	}
	snapshot, err := f.store.Snapshot(t.Context(), 4)
	if err != nil || len(snapshot.Batches) != 1 || snapshot.Sources[0].LastSequence != 1 {
		t.Fatal("lost acknowledgement caused duplicate receiver state")
	}
	publishAssetCatalog(t, f, c, 2)
	f.conf.Grants[0].Generation = 2
	token := strings.Repeat("rotated-catalog-token-", 3)
	hash := sha256.Sum256([]byte(token))
	f.conf.Grants[0].TokenSHA256 = hex.EncodeToString(hash[:])
	if err := f.store.Reload(f.conf); err != nil {
		t.Fatal(err)
	}
	f.setup.Generation = 2
	f.configure(t)
	f.write(t, "credentials/source.token", []byte(token))
	accepted := step(t, s, "accepted", 3, false)
	assetSpoolHealth(t, accepted, c.reg.Format, 2, accepted.ReceivedAt)
	f.setup.Generation = 1
	f.configure(t)
	step(t, s, "spool_binding_changed", 3, false)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := rc.OpenSpool(f.root, nil); err == nil {
		_ = other.Close()
		t.Fatal("asset grant generation rollback accepted after restart")
	}
}

func TestCatalogSpoolIndependentScopeAndInput(t *testing.T) {
	var calls atomic.Int32
	f, c := newCatalogSpool(t, "kubernetes", func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			next.ServeHTTP(w, r)
		})
	})
	original := publishAssetCatalog(t, f, c, 1)
	s := f.open(t)
	for _, alter := range []func(*rc.AssetCatalogRegistration){
		func(r *rc.AssetCatalogRegistration) { r.TargetRef = "different-authorized-target" },
		func(r *rc.AssetCatalogRegistration) { r.Namespace = "another-namespace" },
		func(r *rc.AssetCatalogRegistration) {
			docker := catalog(t, "docker").reg
			r.Format, r.Namespace, r.ListResourceVersion, r.Bindings = docker.Format, "", "", docker.Bindings
		},
	} {
		changed := original
		alter(&changed)
		f.write(t, "registrations/"+batchFile(1), encode(t, changed))
		step(t, s, "asset_catalog_scope_mismatch", 1, false)
	}
	if calls.Load() != 0 {
		t.Fatal("out-of-scope registration reached receiver")
	}
	f.write(t, "registrations/"+batchFile(1), encode(t, original))
	f.write(t, "exports/"+batchFile(1), bytes.ReplaceAll(c.raw, []byte("PRIVATE-FIXTURE"), []byte("MODIFIED-FIXTURE")))
	step(t, s, "asset_catalog_digest_mismatch", 1, false)
	f.write(t, "exports/"+batchFile(1), c.raw)
	f.write(t, "credentials/source.token", []byte("short"))
	step(t, s, "credentials_unavailable", 1, false)
	if calls.Load() != 0 {
		t.Fatal("invalid input or credentials caused a request")
	}
	f.write(t, "credentials/source.token", []byte(strings.Repeat("different-token-", 3)))
	step(t, s, "receiver_denied", 1, true)
	f.write(t, "credentials/source.token", []byte(spoolToken))
	step(t, s, "accepted", 2, false)
	f.setup.TargetRef = "new-target"
	f.configure(t)
	step(t, s, "spool_binding_changed", 2, false)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := rc.OpenSpool(f.root, nil); err == nil {
		_ = other.Close()
		t.Fatal("operator target mutation reused an existing asset cursor")
	}
}

func TestCatalogSpoolRegistrationChangeBeforeDelivery(t *testing.T) {
	var requests atomic.Int32
	f, fixture := newCatalogSpool(t, "docker", func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			next.ServeHTTP(w, r)
		})
	})
	original := publishAssetCatalog(t, f, fixture, 1)
	reads := 0
	s, err := rc.OpenSpool(f.root, func() time.Time {
		reads++
		if reads == 3 {
			revoked := original
			revoked.Revoked = true
			f.write(t, "registrations/"+batchFile(1), encode(t, revoked))
		}
		return now
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	step(t, s, "asset_catalog_registration_changed", 1, true)
	step(t, s, "registration_inactive", 1, true)
	if requests.Load() != 0 {
		t.Fatal("operator withdrew a registration before delivery, but a request escaped")
	}
	f.write(t, "registrations/"+batchFile(1), encode(t, original))
	step(t, s, "accepted", 2, false)
}

func TestCatalogSpoolConfigurationBoundaries(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*rc.Delivery, *ingest.Policy)
	}{
		{"missing target", func(d *rc.Delivery, _ *ingest.Policy) { d.TargetRef = "" }},
		{"network target", func(d *rc.Delivery, _ *ingest.Policy) { d.TargetRef = "https://example.invalid" }},
		{"namespace glob", func(d *rc.Delivery, _ *ingest.Policy) { d.Namespace = "*" }},
		{"container namespace", func(d *rc.Delivery, _ *ingest.Policy) { d.CatalogFormat = rc.DockerContainerInspect }},
		{"unknown format", func(d *rc.Delivery, _ *ingest.Policy) { d.CatalogFormat = "another-format" }},
		{"wrong source format", func(_ *rc.Delivery, p *ingest.Policy) { p.Sources[0].Schema = ingest.ToolCallsSchema }},
		{"missing authority", func(_ *rc.Delivery, p *ingest.Policy) { p.Sources[0].AuthorityRef = "" }},
		{"hostname endpoint", func(d *rc.Delivery, _ *ingest.Policy) { d.Endpoint = "http://localhost:8080" }},
		{"external endpoint", func(d *rc.Delivery, _ *ingest.Policy) { d.Endpoint = "http://192.0.2.1:8080" }},
		{"legacy schema with asset fields", func(d *rc.Delivery, _ *ingest.Policy) { d.Schema = rc.SpoolSchema }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, _ := newCatalogSpool(t, "kubernetes", nil)
			test.edit(&f.setup, &f.conf.Policy)
			f.write(t, "policy.json", encode(t, f.conf.Policy))
			f.configure(t)
			if candidate, err := rc.OpenSpool(f.root, nil); err == nil {
				_ = candidate.Close()
				t.Fatal("invalid asset spool registration accepted")
			}
			if _, err := f.root.Stat("state/cursor.db"); !os.IsNotExist(err) {
				t.Fatal("invalid asset spool initialized durable state")
			}
		})
	}
}

// Build a pending cursor in the previous OTLP v1 on-disk form independently
// of the generalized worker. It must resume without migration or new identity.
func TestLegacyOTLPSpoolCursorCompatibility(t *testing.T) {
	f := newSpool(t, nil)
	f.publish(t, 1, 1)
	manifest, err := f.root.ReadFile("registrations/" + batchFile(1))
	if err != nil {
		t.Fatal(err)
	}
	input, err := f.root.ReadFile("exports/" + batchFile(1))
	if err != nil {
		t.Fatal(err)
	}
	connector, err := rc.Open(raw(t, "policy"), manifest, now)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := connector.Convert(input, now)
	if err != nil {
		t.Fatal(err)
	}
	legacyBinding, err := evidence.HashValue(struct {
		Policy   ingest.Policy
		Endpoint string
		Source   string
	}{f.conf.Policy, f.setup.Endpoint, f.setup.SourceID})
	if err != nil {
		t.Fatal(err)
	}
	legacy := encode(t, struct {
		Binding    string `json:"binding"`
		Generation uint64 `json:"generation"`
		Next       uint64 `json:"next_sequence"`
		Pending    string `json:"pending_projection"`
	}{legacyBinding, 1, 1, evidence.HashBytes(projection.Data)})
	db, err := bolt.Open(filepath.Join(f.path, "state", "cursor.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucket([]byte("otlp-spool/v1"))
		if err != nil {
			return err
		}
		if err := bucket.Put([]byte("cursor"), legacy); err != nil {
			return err
		}
		return bucket.Put([]byte("checksum"), []byte(evidence.HashBytes(legacy)))
	})
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal("could not create legacy cursor")
	}
	s := f.open(t)
	accepted := step(t, s, "accepted", 2, false)
	if accepted.CatalogHealth != (rc.CatalogSpoolHealth{}) || strings.Contains(string(encode(t, accepted)), "catalog_health") {
		t.Fatal("legacy progress JSON format changed")
	}
}
