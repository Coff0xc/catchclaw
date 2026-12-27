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
		c.Consumers[1].Capabilities = []string{CapabilityOperations}
	})
	headers := demoConsumerHeaders(f.Demo, "crm-reader")
	for _, path := range []string{HealthPath, ReadyPath} {
		var probe map[string]string
		f.send(t, http.MethodGet, path, nil, nil, http.StatusOK, &probe)
		if len(probe) != 1 || probe["status"] != "ready" {
			t.Fatalf("unexpected public probe response: %v", probe)
		}
	}
	f.send(t, http.MethodGet, OperationsPath, nil, nil, http.StatusUnauthorized, nil)
	f.send(t, http.MethodGet, OperationsPath, demoConsumerHeaders(f.Demo, "reviewer-demo"), nil, http.StatusForbidden, nil)
	f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusForbidden, nil)
	f.pushAll(t)
	var startedAt time.Time
	get := func() scopeOperations {
		t.Helper()
		var report operationsReport
		f.send(t, http.MethodGet, OperationsPath, headers, nil, http.StatusOK, &report)
		if report.Schema != "catchclaw.runtime-operations/v1" || len(report.Scopes) != 1 ||
			report.Scopes[0].Scope != f.Proposal.Scope {
			t.Fatalf("operations scope escaped grant: %+v", report)
		}
		if report.ConfigRevision != f.Config.Revision || report.RuntimeStartedAt.IsZero() ||
			report.RuntimeStartedAt.After(report.Scopes[0].CapturedAt) {
			t.Fatalf("missing accepted configuration or runtime start: %+v", report)
		}
		if startedAt.IsZero() {
			startedAt = report.RuntimeStartedAt
		} else if !startedAt.Equal(report.RuntimeStartedAt) {
			t.Fatal("runtime start changed between requests")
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
	previousStart := startedAt
	startedAt = time.Time{}
	restored := get()
	if startedAt.Equal(previousStart) || restored.CheckpointedBatches < partial.CheckpointedBatches {
		t.Fatal("restart identity did not change or checkpoint was lost")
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
	if report.ConfigRevision != next.Revision || !report.RuntimeStartedAt.Equal(startedAt) ||
		report.BackgroundEnabled || report.Scopes[0].Worker != nil || report.Scopes[0].CheckpointedBatches != 7 {
		t.Fatalf("disabled worker failed to preserve checkpoint: %+v", report)
	}
	next.Revision++
	next.BackgroundPreflightIntervalMS = 100
	f.save(t, next)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	f.send(t, http.MethodGet, OperationsPath, headers, nil, http.StatusOK, &report)
	if report.ConfigRevision != next.Revision || !report.RuntimeStartedAt.Equal(startedAt) || !report.BackgroundEnabled {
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

func TestCorrelationBackgroundMappingsAndAuthorizedOperations(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		other := c.Mappings[0]
		other.RootTaskID = "another-enterprise"
		c.Mappings = append(c.Mappings, other)
		c.Consumers[0].Capabilities = append(c.Consumers[0].Capabilities, CapabilityOperations)
		c.Consumers[1].Capabilities = append(c.Consumers[1].Capabilities, CapabilityOperations, CapabilityCorrelate)
		c.Consumers[2].Capabilities = append(c.Consumers[2].Capabilities, CapabilityOperations)
	})
	headers := demoConsumerHeaders(f.Demo, "reviewer-demo")
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	f.send(t, http.MethodGet, OperationsPath, nil, nil, http.StatusUnauthorized, nil)
	f.pushAll(t)
	var calls map[string]any
	for _, batch := range f.Exports {
		if batch.SourceID == "a-calls" {
			if err := json.Unmarshal(batch.Data, &calls); err != nil {
				t.Fatal(err)
			}
		}
	}
	if calls == nil {
		t.Fatal("missing invocation fixture")
	}
	producer := demoProducerHeaders(f.Demo, "a-calls")
	send := func(seq int) {
		t.Helper()
		calls["batch_id"] = fmt.Sprintf("call-snapshot-%d", seq)
		producer[livefeed.SequenceHeader] = strconv.Itoa(seq)
		f.send(t, http.MethodPost, livefeed.PushPath, producer, calls, http.StatusCreated, nil)
	}
	for seq := 2; seq <= 270; seq++ {
		send(seq)
	}
	get := func() operationsReport {
		t.Helper()
		var r operationsReport
		f.send(t, http.MethodGet, OperationsPath, headers, nil, http.StatusOK, &r)
		if len(r.Correlations) != 2 || r.CorrelationBackgroundEnabled == nil || r.CorrelationIntervalMS == nil ||
			r.Correlations[0].RootTaskID != f.Config.Mappings[0].RootTaskID || r.Correlations[1].RootTaskID != "another-enterprise" {
			t.Fatalf("authorized mapped roots missing %+v", r)
		}
		return r
	}
	for _, id := range []string{"crm-reader", "control-demo"} {
		var denied operationsReport
		f.send(t, http.MethodGet, OperationsPath, demoConsumerHeaders(f.Demo, id), nil, http.StatusOK, &denied)
		if len(denied.Correlations) != 0 || denied.CorrelationBackgroundEnabled != nil || denied.CorrelationIntervalMS != nil {
			t.Fatalf("consumer %s received unauthorized mapping metrics %+v", id, denied)
		}
	}
	cold := get()
	for _, p := range cold.Correlations {
		if *cold.CorrelationBackgroundEnabled || *cold.CorrelationIntervalMS != 0 || p.PendingBatches != 275 ||
			p.CheckpointedBatches != 0 || p.Worker != nil || p.RequiredSources != 6 {
			t.Fatalf("disabled worker warmed a correlation checkpoint %+v", p)
		}
	}
	config := cloneConfig(t, f.Config)
	config.Revision++
	config.BackgroundPreflightIntervalMS = 100
	config.BackgroundPreflightBatchLimit = 128
	config.BackgroundAssetIntervalMS = 100
	config.BackgroundCorrelationIntervalMS = 300
	f.save(t, config)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	wait := func(check func(operationsReport) bool) operationsReport {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			r := get()
			for _, p := range r.Correlations {
				if p.Worker != nil && p.Worker.AppliedBatches > 128 {
					t.Fatalf("unbounded correlation segment %+v", p.Worker)
				}
			}
			if check(r) {
				return r
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("background mappings failed to reach requested position")
		return operationsReport{}
	}
	partial := wait(func(r operationsReport) bool { return r.Correlations[0].CheckpointedBatches >= 128 })
	if !*partial.CorrelationBackgroundEnabled || *partial.CorrelationIntervalMS != 300 ||
		partial.Correlations[0].CheckpointedBatches != partial.Correlations[1].CheckpointedBatches {
		t.Fatal("overlapping mappings did not share source checkpoints")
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
	if r := get(); r.Correlations[0].CheckpointedBatches < partial.Correlations[0].CheckpointedBatches {
		t.Fatal("correlation checkpoint lost on restart")
	}
	full := wait(func(r operationsReport) bool {
		return r.Correlations[0].IndexReady && r.Correlations[1].IndexReady &&
			r.Correlations[0].Worker != nil && r.Correlations[1].Worker != nil
	})
	for _, p := range full.Correlations {
		if p.CheckpointedBatches != 275 || p.PendingBatches != 0 || p.BlockedSources != 0 || !p.Fresh {
			t.Fatalf("mapping worker failed without query %+v", p)
		}
	}
	// The first association evaluation is warm even though the other two
	// schedules were faster and no association endpoint was called.
	report, _, progress, err := f.server.service.feed.EvaluateCorrelation(t.Context(), config.Mappings[0], f.Query, config.Consumers[0].ExpiresAt)
	if err != nil || progress.AppliedBatches != 0 || report.Decision != "linked" {
		t.Fatalf("background checkpoint not usable %+v %+v %v", report, progress, err)
	}
	config.Revision++
	config.BackgroundCorrelationIntervalMS = 0
	f.save(t, config)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	send(271)
	paused := wait(func(r operationsReport) bool {
		return slices.ContainsFunc(r.Scopes, func(p scopeOperations) bool { return p.Scope == f.Proposal.Scope && p.CheckpointedBatches == 277 })
	})
	for _, p := range paused.Correlations {
		if *paused.CorrelationBackgroundEnabled || p.Worker != nil || p.PendingBatches != 1 || p.CheckpointedBatches != 275 {
			t.Fatalf("paused correlation projection advanced %+v", p)
		}
	}
	config.Revision++
	config.BackgroundCorrelationIntervalMS = 100
	f.save(t, config)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	resumed := wait(func(r operationsReport) bool {
		return r.Correlations[0].CheckpointedBatches == 276 && r.Correlations[1].CheckpointedBatches == 276
	})
	if !*resumed.CorrelationBackgroundEnabled || resumed.Correlations[0].PendingBatches != 0 {
		t.Fatal("correlation resume failed")
	}
	i := slices.IndexFunc(config.Feed.Grants, func(g livefeed.Grant) bool { return g.SourceID == "b-ledger" })
	if i < 0 {
		t.Fatal("missing mapped outcome source")
	}
	config.Revision++
	config.Feed.Grants[i].Generation++
	config.Feed.Grants[i].Revoked = true
	f.save(t, config)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	for _, p := range get().Correlations {
		if p.CheckpointedBatches != 275 || p.PendingBatches != 0 || p.BlockedSources != 1 || p.Fresh || p.Worker != nil {
			t.Fatalf("revoked source contributed mapping telemetry %+v", p)
		}
	}
	config.Revision++
	config.Consumers[0].Generation++
	config.Consumers[0].Revoked = true
	f.save(t, config)
	f.send(t, http.MethodGet, OperationsPath, headers, nil, http.StatusUnauthorized, nil)
}

func TestCorrelationScheduleValidationAndGrantTransition(t *testing.T) {
	now := time.Now().UTC()
	demo, err := NewDemo(now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(demo.Config)
	if err != nil || strings.Contains(string(raw), "background_correlation_interval_ms") {
		t.Fatal("legacy config JSON changed")
	}
	for _, interval := range []int{-1, 1, 99, 600001} {
		c := demo.Config
		c.BackgroundCorrelationIntervalMS = interval
		if c.Validate() == nil {
			t.Fatalf("invalid interval %d accepted", interval)
		}
	}
	for _, interval := range []int{0, 100, 600000} {
		c := demo.Config
		c.BackgroundCorrelationIntervalMS = interval
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		c.SnapshotLimit = 256
		if (c.Validate() == nil) != (interval == 0) {
			t.Fatalf("bounded snapshot conflict not enforced for %d", interval)
		}
	}
	bounded := newFixture(t, func(c *Config) {
		c.SnapshotLimit = 256
		c.Consumers[0].Capabilities = append(c.Consumers[0].Capabilities, CapabilityOperations)
	})
	var boundedReport operationsReport
	bounded.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	bounded.send(t, http.MethodGet, OperationsPath, demoConsumerHeaders(bounded.Demo, "reviewer-demo"), nil, http.StatusOK, &boundedReport)
	if len(boundedReport.Correlations) != 0 || boundedReport.CorrelationBackgroundEnabled != nil {
		t.Fatal("bounded legacy snapshot mode exposed unused projection metrics")
	}
	registration := fieldRegistrationFixture(now)
	registration.BackgroundCorrelationIntervalMS = 450
	workspace, err := ProvisionField(filepath.Join(t.TempDir(), "field"), writeRegistrationFixture(t, registration), now)
	if err != nil {
		t.Fatal(err)
	}
	config, err := ReadConfig(workspace.Config)
	if err != nil || config.BackgroundCorrelationIntervalMS != 450 {
		t.Fatalf("correlation schedule lost during provisioning %v", err)
	}
	set := demo.Config.Mappings[0]
	i := slices.IndexFunc(demo.Config.Feed.Grants, func(g livefeed.Grant) bool { return g.SourceID == set.Required[0].OutcomeSourceID })
	demo.Config.Feed.Grants[i].ExpiresAt = now.Add(time.Second)
	captured := []correlationOperations{{RootTaskID: set.RootTaskID, CorrelationProgress: livefeed.CorrelationProgress{CapturedAt: now}}}
	if !correlationOperationSourcesCurrent(demo.Config, captured, now) || correlationOperationSourcesCurrent(demo.Config, captured, now.Add(time.Second)) ||
		correlationWorkerVisible(demo.Config, set, now.Add(time.Second)) {
		t.Fatal("grant expiry did not suppress stale mapping publication")
	}
}
