package runtimeapi

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func TestRuntimeControlInstanceReadinessAndRecovery(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Consumers[1].Capabilities = []string{CapabilityOperations}
	})
	f.pushAll(t)
	operator := demoConsumerHeaders(f.Demo, "crm-reader")
	reviewer := demoConsumerHeaders(f.Demo, "reviewer-demo")
	var original reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, reviewer, f.Proposal, http.StatusOK, &original)
	service := f.server.service

	assertReady := func() {
		t.Helper()
		for _, path := range []string{HealthPath, ReadyPath} {
			var out map[string]string
			f.send(t, http.MethodGet, path, nil, nil, http.StatusOK, &out)
			if len(out) != 1 || out["status"] != "ready" {
				t.Fatalf("public probe returned unexpected metadata: %+v", out)
			}
		}
		var report operationsReport
		f.send(t, http.MethodGet, OperationsPath, operator, nil, http.StatusOK, &report)
		if !report.ReviewWritesReady || report.ConfigRevision != f.Config.Revision {
			t.Fatal("original control instance did not recover its write readiness")
		}
		var audit AuditPage
		f.send(t, http.MethodGet, AuditPath, reviewer, nil, http.StatusOK, &audit)
		if len(audit.Entries) != 1 || !reflect.DeepEqual(audit.Entries[0], original.Receipt) {
			t.Fatal("instance failure changed original review receipt")
		}
	}
	assertReady()
	for _, tc := range []struct {
		name  string
		value []byte
	}{
		{"missing", nil},
		{"malformed", []byte("invalid")},
		{"foreign", []byte(evidence.HashBytes([]byte("separate synthetic control instance")))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service.mu.Lock()
			err := service.control.db.Update(func(tx *bolt.Tx) error {
				bucket := tx.Bucket(controlBucket)
				if tc.value == nil {
					return bucket.Delete(instanceKey)
				}
				return bucket.Put(instanceKey, tc.value)
			})
			service.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			// Health remains the accepted configuration probe, separate from
			// durable readiness and protected evidence/audit operations.
			var health map[string]string
			f.send(t, http.MethodGet, HealthPath, nil, nil, http.StatusOK, &health)
			if len(health) != 1 || health["status"] != "ready" {
				t.Fatal("config health was conflated with durable readiness")
			}
			reject := func(method, path string, headers map[string]string, body any, code string) {
				t.Helper()
				var out map[string]string
				f.send(t, method, path, headers, body, http.StatusServiceUnavailable, &out)
				if len(out) != 1 || out["code"] != code {
					t.Fatalf("unexpected instance failure response: %+v", out)
				}
			}
			reject(http.MethodGet, ReadyPath, nil, nil, "runtime_unavailable")
			reject(http.MethodGet, OperationsPath, operator, nil, "operations_unavailable")
			reject(http.MethodGet, AuditPath, reviewer, nil, "audit_unavailable")
			reject(http.MethodPost, DecisionPath, reviewer, f.Proposal, "audit_unavailable")
			// A configuration update cannot publish while its control instance
			// differs; retain the actual accepted revision and both stores.
			next := cloneConfig(t, f.Config)
			next.Revision++
			f.save(t, next)
			reject(http.MethodGet, HealthPath, nil, nil, "runtime_unavailable")
			f.save(t, f.Config)
			service.mu.Lock()
			err = service.control.db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket(controlBucket).Put(instanceKey, []byte(service.control.instance))
			})
			service.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			assertReady()
		})
	}
}

func TestReadinessPublicationConfigReadback(t *testing.T) {
	f := newFixture(t, nil)
	s := f.server.service
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		originalDigest, originalRevision := s.digest, s.config.Revision
		check := func() {
			t.Helper()
			if !s.readyConfigCurrent(t.Context()) {
				t.Fatal("unchanged accepted configuration was not ready")
			}
		}
		check()
		next := cloneConfig(t, f.Config)
		next.Revision++
		f.save(t, next)
		if s.readyConfigCurrent(t.Context()) || s.config.Revision != originalRevision || s.digest != originalDigest {
			t.Error("readiness accepted or adopted a different operator config")
		}
		// A same-revision semantic change and an invalid file also differ from
		// the exact configuration checked at the start of a probe.
		next.Revision = originalRevision
		next.MaxAuditEntries--
		f.save(t, next)
		if candidate, err := ReadConfig(s.configPath); err != nil || candidate.Revision != originalRevision {
			t.Fatalf("invalid same-revision fixture: %v", err)
		}
		if s.readyConfigCurrent(t.Context()) {
			t.Error("readiness ignored same-revision config change")
		}
		if err := os.WriteFile(filepath.Join(f.directory, "config.json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if s.readyConfigCurrent(t.Context()) {
			t.Error("readiness accepted malformed configuration")
		}
		f.save(t, f.Config)
		check()
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		if s.readyConfigCurrent(canceled) {
			t.Error("readiness accepted canceled publication")
		}
	}()
	var ready map[string]string
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, &ready)
	if len(ready) != 1 || ready["status"] != "ready" {
		t.Fatal("restored current config did not restore actual readiness")
	}
}
