package runtimeapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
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

func TestAssetBackgroundWorkerAlongsidePreflight(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Consumers[1].Capabilities = append(c.Consumers[1].Capabilities, CapabilityOperations)
	})
	headers := demoConsumerHeaders(f.Demo, "crm-reader")
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	f.send(t, http.MethodGet, OperationsPath, nil, nil, http.StatusUnauthorized, nil)
	f.send(t, http.MethodGet, OperationsPath, demoConsumerHeaders(f.Demo, "reviewer-demo"), nil, http.StatusForbidden, nil)
	f.pushAll(t)
	var directory map[string]any
	for _, batch := range f.Exports {
		if batch.SourceID == "a-directory" {
			if err := json.Unmarshal(batch.Data, &directory); err != nil {
				t.Fatal(err)
			}
		}
	}
	if directory == nil {
		t.Fatal("missing registered directory fixture")
	}
	producer := demoProducerHeaders(f.Demo, "a-directory")
	send := func(seq int) {
		t.Helper()
		directory["batch_id"] = fmt.Sprintf("directory-batch-%d", seq)
		producer[livefeed.SequenceHeader] = strconv.Itoa(seq)
		f.send(t, http.MethodPost, livefeed.PushPath, producer, directory, http.StatusCreated, nil)
	}
	for seq := 2; seq <= 270; seq++ {
		send(seq)
	}
	get := func() operationsReport {
		t.Helper()
		var report operationsReport
		f.send(t, http.MethodGet, OperationsPath, headers, nil, http.StatusOK, &report)
		if len(report.Scopes) != 1 || report.Scopes[0].Scope != f.Proposal.Scope ||
			report.Scopes[0].Asset.Scope != f.Proposal.Scope || report.Scopes[0].Asset.ClassificationRuleDigest != assetgraph.ClassificationRuleDigest() {
			t.Fatalf("scope or classification digest drift %+v", report)
		}
		return report
	}
	cold := get()
	if cold.AssetBackgroundEnabled || cold.BackgroundEnabled || cold.Scopes[0].Asset.ThroughBatches != 0 ||
		cold.Scopes[0].Asset.PendingBatches != 270 || cold.Scopes[0].Asset.Worker != nil {
		t.Fatalf("disabled asset schedule advanced index %+v", cold)
	}
	config := cloneConfig(t, f.Config)
	config.Revision++
	config.BackgroundPreflightIntervalMS = 300
	config.BackgroundPreflightBatchLimit = 128
	config.BackgroundAssetIntervalMS = 100
	f.save(t, config)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	wait := func(check func(operationsReport) bool) operationsReport {
		t.Helper()
		deadline := time.Now().Add(12 * time.Second)
		for time.Now().Before(deadline) {
			report := get()
			if v := report.Scopes[0].Asset.Worker; v != nil && v.AppliedBatches > 128 {
				t.Fatalf("unbounded asset worker: %+v", v)
			}
			if check(report) {
				return report
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("background projections did not reach requested progress")
		return operationsReport{}
	}
	partial := wait(func(r operationsReport) bool { return r.Scopes[0].Asset.ThroughBatches >= 128 })
	if !partial.AssetBackgroundEnabled || partial.AssetIntervalMS != 100 || !partial.BackgroundEnabled || partial.IntervalMS != 300 {
		t.Fatal("independent background configuration unavailable")
	}
	if err := f.server.close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	restarted, err := startDemoServer(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	f.server = restarted
	if restored := get(); restored.Scopes[0].Asset.ThroughBatches < partial.Scopes[0].Asset.ThroughBatches {
		t.Fatal("asset checkpoint lost on restart")
	}
	// The faster asset schedule must not continually postpone the slower
	// preflight schedule. Neither projection has seen a query request.
	full := wait(func(r operationsReport) bool {
		return r.Scopes[0].Asset.ThroughBatches == 270 && r.Scopes[0].CheckpointedBatches == 276
	})
	a := full.Scopes[0].Asset
	if !a.Complete || !a.IndexReady || !a.Fresh || a.PendingBatches != 0 || a.BlockedSources != 0 ||
		a.Worker == nil || full.Scopes[0].Worker == nil {
		t.Fatalf("combined worker checkpoint incomplete %+v", full)
	}
	// Pause only the asset projection, keep the other schedule running.
	config.Revision++
	config.BackgroundAssetIntervalMS = 0
	config.BackgroundPreflightIntervalMS = 100
	f.save(t, config)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	send(271)
	paused := wait(func(r operationsReport) bool { return r.Scopes[0].CheckpointedBatches == 277 })
	if paused.AssetBackgroundEnabled || !paused.BackgroundEnabled || paused.Scopes[0].Asset.ThroughBatches != 270 ||
		paused.Scopes[0].Asset.PendingBatches != 1 || paused.Scopes[0].Asset.Worker != nil {
		t.Fatalf("paused asset projection did not stay paused %+v", paused)
	}
	// Reverse the intervals: the fast preflight schedule must not postpone
	// the slower asset schedule.
	config.Revision++
	config.BackgroundAssetIntervalMS = 350
	f.save(t, config)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	resumed := wait(func(r operationsReport) bool { return r.Scopes[0].Asset.ThroughBatches == 271 })
	if !resumed.AssetBackgroundEnabled || !resumed.Scopes[0].Asset.Complete || resumed.Scopes[0].Asset.PendingBatches != 0 {
		t.Fatalf("asset resume incomplete %+v", resumed)
	}
	// The other worker can be stopped independently without stopping the
	// asset projection.
	config.Revision++
	config.BackgroundPreflightIntervalMS = 0
	config.BackgroundAssetIntervalMS = 100
	f.save(t, config)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	send(272)
	assetOnly := wait(func(r operationsReport) bool { return r.Scopes[0].Asset.ThroughBatches == 272 })
	if assetOnly.BackgroundEnabled || assetOnly.Scopes[0].Worker != nil || assetOnly.Scopes[0].CheckpointedBatches != 277 ||
		!assetOnly.AssetBackgroundEnabled || !assetOnly.Scopes[0].Asset.Complete {
		t.Fatalf("asset-only schedule failed %+v", assetOnly)
	}
	// Operator revocation removes even prior indexed positions and worker
	// counters from the asset operation view.
	i := slices.IndexFunc(config.Feed.Grants, func(g livefeed.Grant) bool { return g.SourceID == "a-directory" })
	if i < 0 {
		t.Fatal("missing directory authority")
	}
	config.Revision++
	config.Feed.Grants[i].Generation++
	config.Feed.Grants[i].Revoked = true
	f.save(t, config)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	revoked := get().Scopes[0].Asset
	if revoked.ThroughBatches != 0 || revoked.PendingBatches != 0 || revoked.BlockedSources != 1 || revoked.Fresh ||
		revoked.Complete || revoked.OldestActiveReceiptAt != nil || revoked.Worker != nil {
		t.Fatalf("revoked source progress disclosed %+v", revoked)
	}
}

func TestAssetScheduleValidationAndProvisioning(t *testing.T) {
	now := time.Now().UTC()
	demo, err := NewDemo(now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(demo.Config)
	if err != nil || strings.Contains(string(raw), "background_asset_interval_ms") {
		t.Fatal("disabled configuration changed legacy JSON")
	}
	for _, interval := range []int{-1, 1, 99, 600001} {
		config := demo.Config
		config.BackgroundAssetIntervalMS = interval
		if config.Validate() == nil {
			t.Fatalf("invalid interval %d accepted", interval)
		}
	}
	for _, interval := range []int{0, 100, 600000} {
		config := demo.Config
		config.BackgroundAssetIntervalMS = interval
		config.SnapshotLimit = 256
		if err := config.Validate(); err != nil {
			t.Fatalf("asset-only background in snapshot mode failed: %v", err)
		}
	}
	registration := fieldRegistrationFixture(now)
	registration.BackgroundAssetIntervalMS = 450
	workspace, err := ProvisionField(filepath.Join(t.TempDir(), "field"), writeRegistrationFixture(t, registration), now)
	if err != nil {
		t.Fatal(err)
	}
	config, err := ReadConfig(workspace.Config)
	if err != nil || config.BackgroundAssetIntervalMS != 450 {
		t.Fatalf("asset schedule lost during provisioning %v", err)
	}
}
