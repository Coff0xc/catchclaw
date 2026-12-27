package runtimeapi

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
)

// An operations-only consumer sees authorized aggregate progress. Withdrawal
// hides a source's prior positions but leaves the durable state available for
// an independently registered same-scope renewal.
func TestPreflightOperationsSourceWithdrawal(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.BackgroundPreflightIntervalMS = 100
		c.Consumers[1].Capabilities = []string{CapabilityOperations}
	})
	headers := demoConsumerHeaders(f.Demo, "crm-reader")
	f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusForbidden, nil)
	f.pushAll(t)
	get := func() scopeOperations {
		t.Helper()
		var report operationsReport
		f.send(t, http.MethodGet, OperationsPath, headers, nil, http.StatusOK, &report)
		if len(report.Scopes) != 1 || report.Scopes[0].Scope != f.Proposal.Scope {
			t.Fatalf("operations escaped authorized scope: %+v", report)
		}
		return report.Scopes[0]
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		item := get()
		if item.CheckpointedBatches == 7 && item.Worker != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("preflight worker did not checkpoint the authorized sources: %+v", item)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// A gap at a separate source prevents automatic checkpoint advancement.
	// A second ledger batch is accepted but remains pending.
	push := func(source string, seq int, status int) {
		t.Helper()
		i := slices.IndexFunc(f.Exports, func(batch DemoExport) bool { return batch.SourceID == source })
		if i < 0 {
			t.Fatal("missing synthetic source export")
		}
		var body map[string]any
		if err := json.Unmarshal(f.Exports[i].Data, &body); err != nil {
			t.Fatal(err)
		}
		body["batch_id"] = source + "-operations-" + strconv.Itoa(seq)
		producer := demoProducerHeaders(f.Demo, source)
		producer[livefeed.SequenceHeader] = strconv.Itoa(seq)
		f.send(t, http.MethodPost, livefeed.PushPath, producer, body, status, nil)
	}
	push("a-grants", 3, http.StatusConflict)
	push("a-ledger", 2, http.StatusCreated)
	before := get()
	if before.CheckpointedBatches != 7 || before.PendingBatches != 1 || before.BlockedSources != 1 || before.Worker == nil {
		t.Fatalf("unexpected active progress: %+v", before)
	}

	config := cloneConfig(t, f.Config)
	index := slices.IndexFunc(config.Feed.Grants, func(grant livefeed.Grant) bool { return grant.SourceID == "a-ledger" })
	if index < 0 {
		t.Fatal("missing independently registered ledger")
	}
	config.Revision++
	config.Feed.Grants[index].Generation++
	config.Feed.Grants[index].Revoked = true
	f.save(t, config)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)

	// Wait for a new in-process worker attempt under the revoked config,
	// then verify its counters cannot be published alongside aggregate data.
	deadline = time.Now().Add(10 * time.Second)
	for {
		service := f.server.service
		service.mu.Lock()
		attempt := service.workerStatus[f.Proposal.Scope]
		service.mu.Unlock()
		if attempt.Attempts != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker failed to account for paused scope")
		}
		time.Sleep(20 * time.Millisecond)
	}
	revoked := get()
	if revoked.CheckpointedBatches != 6 || revoked.PendingBatches != 0 || revoked.BlockedSources != 2 ||
		revoked.RelevantSources != 7 || revoked.Fresh || revoked.Worker != nil {
		t.Fatalf("withdrawn source positions or worker statistics disclosed: %+v", revoked)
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
	restored := get()
	if restored.CheckpointedBatches != 6 || restored.PendingBatches != 0 || restored.BlockedSources != 2 || restored.Worker != nil {
		t.Fatalf("withdrawn metadata disclosed on reopen: %+v", restored)
	}

	_, digest, err := demoToken()
	if err != nil {
		t.Fatal(err)
	}
	config.Revision++
	config.Feed.Grants[index].Generation++
	config.Feed.Grants[index].Revoked = false
	config.Feed.Grants[index].TokenSHA256 = digest
	f.save(t, config)
	f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	renewed := get()
	if renewed.CheckpointedBatches != 7 || renewed.PendingBatches != 1 || renewed.BlockedSources != 1 || renewed.Fresh {
		t.Fatalf("new source authority did not recover existing positions: %+v", renewed)
	}
	t.Logf("checkpointed/pending: active=%d/%d, revoked=%d/%d, reopened=%d/%d, renewed=%d/%d; revoked worker statistics withheld",
		before.CheckpointedBatches, before.PendingBatches, revoked.CheckpointedBatches, revoked.PendingBatches,
		restored.CheckpointedBatches, restored.PendingBatches, renewed.CheckpointedBatches, renewed.PendingBatches)
}

// Publication must recheck relevant sources at the final response boundary,
// including overlapping time windows and exact grant expiry.
func TestPreflightOperationAuthorityWindow(t *testing.T) {
	at := time.Now().UTC()
	demo, err := NewDemo(at)
	if err != nil {
		t.Fatal(err)
	}
	scope := demo.Proposal.Scope
	current := []livefeed.ScopeProgress{{Scope: scope, CapturedAt: at}}
	expiry := at.Add(time.Second)
	for i := range demo.Config.Feed.Grants {
		if demo.Config.Feed.Grants[i].SourceID == "b-ledger" {
			demo.Config.Feed.Grants[i].ExpiresAt = expiry
		}
	}
	if !preflightOperationSourcesCurrent(demo.Config, current, expiry) || !preflightWorkerVisible(demo.Config, scope, expiry) {
		t.Fatal("an unrelated source window affected the scoped response")
	}
	for i := range demo.Config.Feed.Grants {
		if demo.Config.Feed.Grants[i].SourceID == "a-ledger" {
			demo.Config.Feed.Grants[i].ExpiresAt = expiry
		}
	}
	if !preflightOperationSourcesCurrent(demo.Config, current, expiry.Add(-time.Nanosecond)) ||
		!preflightWorkerVisible(demo.Config, scope, at) {
		t.Fatal("active grant window was held")
	}
	if preflightOperationSourcesCurrent(demo.Config, current, expiry) || preflightWorkerVisible(demo.Config, scope, expiry) {
		t.Fatal("expired grant could publish previously visible progress")
	}
	current[0].CapturedAt = expiry
	if !preflightOperationSourcesCurrent(demo.Config, current, expiry) {
		t.Fatal("a fresh redacted capture could not be published")
	}

	// A grant becoming active also changes the captured view. The next
	// request can publish the newly authorized positions.
	for i := range demo.Config.Feed.Grants {
		if demo.Config.Feed.Grants[i].SourceID == "a-ledger" {
			demo.Config.Feed.Grants[i].NotBefore = expiry.Add(time.Second)
			demo.Config.Feed.Grants[i].ExpiresAt = expiry.Add(time.Hour)
		}
	}
	if preflightWorkerVisible(demo.Config, scope, expiry) ||
		preflightOperationSourcesCurrent(demo.Config, current, expiry.Add(time.Second)) {
		t.Fatal("a newly active grant could publish a stale capture")
	}
}
