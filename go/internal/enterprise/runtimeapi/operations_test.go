package runtimeapi

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRuntimeBackgroundOperationAndRestart(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.BackgroundPreflightIntervalMS = 100
		c.BackgroundPreflightBatchLimit = 1
		c.Consumers[1].Capabilities = append(c.Consumers[1].Capabilities, CapabilityOperations)
	})
	headers := demoConsumerHeaders(f.Demo, "crm-reader")
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	f.send(t, http.MethodGet, OperationsPath, nil, nil, http.StatusUnauthorized, nil)
	f.send(t, http.MethodGet, OperationsPath, demoConsumerHeaders(f.Demo, "reviewer-demo"), nil, http.StatusForbidden, nil)
	f.pushAll(t)
	get := func() scopeOperations {
		t.Helper()
		var report operationsReport
		f.send(t, http.MethodGet, OperationsPath, headers, nil, http.StatusOK, &report)
		if report.Schema != "catchclaw.runtime-operations/v1" || len(report.Scopes) != 1 ||
			report.Scopes[0].Scope != f.Proposal.Scope {
			t.Fatalf("operations scope escaped grant: %+v", report)
		}
		return report.Scopes[0]
	}
	wait := func(want uint64) scopeOperations {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			item := get()
			if item.Worker != nil && item.Worker.AppliedBatches > 1 {
				t.Fatalf("worker exceeded batch limit: %+v", item.Worker)
			}
			if item.CheckpointedBatches >= want {
				return item
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("background checkpoint did not reach %d", want)
		return scopeOperations{}
	}
	// No decision request warms the index. Stop after the first bounded
	// segment, and restart with the same two durable stores.
	partial := wait(1)
	if err := f.server.close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	restarted, err := startDemoServer(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	f.server = restarted
	restored := get()
	if restored.CheckpointedBatches < partial.CheckpointedBatches {
		t.Fatal("checkpoint was lost at shutdown")
	}
	full := wait(7)
	if full.PendingBatches != 0 || full.CheckpointedBatches != 7 || !full.Fresh || full.BlockedSources != 0 {
		t.Fatalf("unexpected final operations %+v", full)
	}
	// Configuration failure is held safely, including the worker, without
	// exposing filesystem details through the public probe.
	path := filepath.Join(f.directory, "config.json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusServiceUnavailable, nil)
	f.send(t, http.MethodGet, OperationsPath, headers, nil, http.StatusServiceUnavailable, nil)
	next := cloneConfig(t, f.Config)
	next.Revision++
	next.BackgroundPreflightIntervalMS = 0
	f.save(t, next)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	var report operationsReport
	f.send(t, http.MethodGet, OperationsPath, headers, nil, http.StatusOK, &report)
	if report.BackgroundEnabled || report.Scopes[0].Worker != nil || report.Scopes[0].CheckpointedBatches != 7 {
		t.Fatalf("disabled worker failed to preserve checkpoint: %+v", report)
	}
	next.Revision++
	next.BackgroundPreflightIntervalMS = 100
	f.save(t, next)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	f.send(t, http.MethodGet, OperationsPath, headers, nil, http.StatusOK, &report)
	if !report.BackgroundEnabled {
		t.Fatal("accepted revised configuration did not enable worker")
	}
}
