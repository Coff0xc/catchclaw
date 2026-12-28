package runtimeapi

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
	bolt "go.etcd.io/bbolt"
)

func TestRuntimeOperationsReviewWriteReadiness(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.MaxAuditEntries = 1
		c.Consumers[1].Capabilities = []string{CapabilityOperations}
	})
	operator := demoConsumerHeaders(f.Demo, "crm-reader")
	reviewer := demoConsumerHeaders(f.Demo, "reviewer-demo")
	get := func(want bool, revision uint64) {
		t.Helper()
		var report struct {
			ReviewWritesReady *bool             `json:"review_writes_ready"`
			ConfigRevision    uint64            `json:"config_revision"`
			Scopes            []scopeOperations `json:"scopes"`
		}
		f.send(t, http.MethodGet, OperationsPath, operator, nil, http.StatusOK, &report)
		if report.ReviewWritesReady == nil || *report.ReviewWritesReady != want || report.ConfigRevision != revision ||
			len(report.Scopes) != 1 || report.Scopes[0].Scope != f.Proposal.Scope {
			t.Fatalf("unexpected scoped write readiness: %+v", report)
		}
	}
	probe := func() {
		t.Helper()
		for _, path := range []string{HealthPath, ReadyPath} {
			var out map[string]string
			f.send(t, http.MethodGet, path, nil, nil, http.StatusOK, &out)
			if len(out) != 1 || out["status"] != "ready" {
				t.Fatal("public probe disclosed audit capacity")
			}
		}
	}
	get(true, f.Config.Revision)
	f.send(t, http.MethodGet, OperationsPath, nil, nil, http.StatusUnauthorized, nil)
	f.send(t, http.MethodGet, OperationsPath, reviewer, nil, http.StatusForbidden, nil)
	f.send(t, http.MethodGet, AuditPath, operator, nil, http.StatusForbidden, nil)
	var first reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, reviewer, f.Proposal, http.StatusOK, &first)
	get(false, f.Config.Revision)
	probe()
	var unavailable, denied map[string]string
	f.send(t, http.MethodPost, DecisionPath, reviewer, f.Proposal, http.StatusServiceUnavailable, &unavailable)
	f.send(t, http.MethodGet, OperationsPath, reviewer, nil, http.StatusForbidden, &denied)
	if len(unavailable) != 1 || unavailable["code"] != "audit_unavailable" || len(denied) != 1 || denied["code"] != "capability_denied" {
		t.Fatal("exhausted write capacity changed an unauthorized or failed review response")
	}
	checkFirst := func() {
		t.Helper()
		var audit AuditPage
		f.send(t, http.MethodGet, AuditPath, reviewer, nil, http.StatusOK, &audit)
		if len(audit.Entries) != 1 || !reflect.DeepEqual(audit.Entries[0], first.Receipt) {
			t.Fatal("capacity exhaustion changed the durable receipt")
		}
	}
	checkFirst()
	reopen := func() {
		t.Helper()
		if err := f.server.close(); err != nil {
			t.Fatal(err)
		}
		f.server = nil
		server, err := startDemoServer(f.directory)
		if err != nil {
			t.Fatal(err)
		}
		f.server = server
	}
	reopen()
	get(false, f.Config.Revision)
	checkFirst()
	probe()
	config := cloneConfig(t, f.Config)
	config.Revision++
	config.MaxAuditEntries = 3
	f.save(t, config)
	get(true, config.Revision)
	var second reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, reviewer, f.Proposal, http.StatusOK, &second)
	reopen()
	get(true, config.Revision)
	var audit AuditPage
	f.send(t, http.MethodGet, AuditPath, reviewer, nil, http.StatusOK, &audit)
	if len(audit.Entries) != 2 || !reflect.DeepEqual(audit.Entries[0], second.Receipt) || !reflect.DeepEqual(audit.Entries[1], first.Receipt) {
		t.Fatal("capacity recovery failed to retain both original receipts")
	}
	t.Log("operations reported available, exhausted, exhausted after restart, available after config update and restart; two original receipts retained")
}

func TestRuntimeReadinessRequiresControlStoreMetadata(t *testing.T) {
	for _, name := range []string{"audit", "request bindings", "admission", "admission marker"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, func(c *Config) {
				c.Consumers[1].Capabilities = []string{CapabilityOperations}
			})
			operator := demoConsumerHeaders(f.Demo, "crm-reader")
			// Simulate a local control-store fault while the test-owned service
			// holds the database. Production readiness only reads these records.
			service := f.server.service
			service.mu.Lock()
			err := service.control.db.Update(func(tx *bolt.Tx) error {
				switch name {
				case "audit":
					return tx.DeleteBucket(auditBucket)
				case "request bindings":
					return tx.DeleteBucket(bindingBucket)
				case "admission":
					return tx.DeleteBucket(admissionBucket)
				default:
					return tx.Bucket(controlBucket).Delete(admissionMarker)
				}
			})
			service.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			var probe, status map[string]string
			f.send(t, http.MethodGet, HealthPath, nil, nil, http.StatusOK, nil)
			f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusServiceUnavailable, &probe)
			f.send(t, http.MethodGet, OperationsPath, operator, nil, http.StatusServiceUnavailable, &status)
			if len(probe) != 1 || probe["code"] != "runtime_unavailable" || len(status) != 1 || status["code"] != "operations_unavailable" {
				t.Fatal("readiness disclosed details of a control store fault")
			}
		})
	}
}
