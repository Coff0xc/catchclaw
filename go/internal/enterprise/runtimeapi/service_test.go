package runtimeapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
)

func TestRuntimeExerciseAcrossRestart(t *testing.T) {
	result, err := ExerciseDemo(context.Background(), filepath.Join(t.TempDir(), "demo"))
	if err != nil {
		t.Fatal(err)
	}
	if result.BeforeEvidence.Result.Decision != preflight.Hold ||
		result.Allowed.Result.Decision != preflight.Allow || !result.Allowed.Result.UsageKnown ||
		result.Denied.Result.Decision != preflight.Deny || result.Allowed.Result.UsedMinor == nil ||
		*result.Allowed.Result.UsedMinor != 4000 || result.Allowed.Result.Transactions != 1 {
		t.Fatal("unexpected authorization review")
	}
	if result.Correlation.Result.Decision != "linked" || result.Correlation.Result.Counts.Platforms != 2 ||
		result.Correlation.Result.Counts.Calls != 2 || result.Correlation.Result.Counts.BusinessEffects != 2 ||
		result.Correlation.Result.Counts.Delegations != 1 || result.Correlation.Result.Counts.Unresolved != 0 {
		t.Fatal("missing independent cross-platform evidence")
	}
	if result.Replay.Code != "replayed" || result.Status.Generation != result.RestoredStatus.Generation ||
		len(result.RestoredAudit.Entries) != 4 || result.Audit.Entries[0].ReceiptID != result.RestoredAudit.Entries[0].ReceiptID {
		t.Fatal("runtime evidence or audit changed after restart")
	}
}

type integrationFixture struct {
	Demo
	directory string
	server    *demoServer
	client    *http.Client
}

func newFixture(t *testing.T, modify func(*Config)) *integrationFixture {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "runtime")
	demo, err := CreateDemo(directory, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if modify != nil {
		modify(&demo.Config)
		if err := writeJSONFile(filepath.Join(directory, "config.json"), demo.Config); err != nil {
			t.Fatal(err)
		}
	}
	server, err := startDemoServer(directory)
	if err != nil {
		t.Fatal(err)
	}
	f := &integrationFixture{Demo: demo, directory: directory, server: server, client: demoClient()}
	t.Cleanup(func() {
		f.client.CloseIdleConnections()
		if f.server != nil {
			if err := f.server.close(); err != nil {
				t.Error(err)
			}
		}
	})
	return f
}

func (f *integrationFixture) send(t *testing.T, method, path string, headers map[string]string, body any, status int, target any) {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := exchange(context.Background(), f.client, f.server.url, method, path, headers, raw, status, target); err != nil {
		t.Fatal(err)
	}
}

func (f *integrationFixture) pushAll(t *testing.T) {
	t.Helper()
	for _, batch := range f.Exports {
		var out livefeed.Receipt
		err := exchange(context.Background(), f.client, f.server.url, http.MethodPost, livefeed.PushPath,
			demoProducerHeaders(f.Demo, batch.SourceID), batch.Data, http.StatusCreated, &out)
		if err != nil || out.Code != "accepted" {
			t.Fatalf("source %s: %+v %v", batch.SourceID, out, err)
		}
	}
}

func (f *integrationFixture) save(t *testing.T, config Config) {
	t.Helper()
	if err := writeJSONFile(filepath.Join(f.directory, "config.json"), config); err != nil {
		t.Fatal(err)
	}
}

func cloneConfig(t *testing.T, config Config) Config {
	t.Helper()
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var next Config
	if err := json.Unmarshal(raw, &next); err != nil {
		t.Fatal(err)
	}
	return next
}

func TestRuntimeConsumerScopesAndAuditIdentity(t *testing.T) {
	f := newFixture(t, nil)
	f.pushAll(t)
	h := demoConsumerHeaders(f.Demo, "reviewer-demo")
	narrow := demoConsumerHeaders(f.Demo, "crm-reader")
	f.send(t, http.MethodGet, StatusPath, nil, nil, http.StatusUnauthorized, nil)
	wrongRole := demoConsumerHeaders(f.Demo, "reviewer-demo")
	wrongRole["Authorization"] = "Bearer " + f.Secrets.Sources["a-ledger"]
	f.send(t, http.MethodGet, StatusPath, wrongRole, nil, http.StatusUnauthorized, nil)
	var status statusReport
	f.send(t, http.MethodGet, StatusPath, narrow, nil, http.StatusOK, &status)
	if len(status.Sources) != 7 || slices.ContainsFunc(status.Sources, func(source sourceStatus) bool {
		return source.Scope.Connector != "crm-a"
	}) {
		t.Fatal("source status crossed a consumer scope")
	}
	f.send(t, http.MethodPost, CorrelationPath, narrow, f.Query, http.StatusForbidden, nil)
	foreign := f.Proposal
	foreign.TenantID = "foreign-tenant"
	f.send(t, http.MethodPost, DecisionPath, h, foreign, http.StatusForbidden, nil)
	foreign = f.Proposal
	foreign.Scope.Connector = "billing-b"
	f.send(t, http.MethodPost, DecisionPath, narrow, foreign, http.StatusForbidden, nil)
	var reviewed reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, h, f.Proposal, http.StatusOK, &reviewed)
	if reviewed.Result.Decision != preflight.Allow {
		t.Fatal("approved scoped proposal was not reviewed")
	}
	changed := f.Proposal
	changed.AmountMinor = demoMinor(6001)
	f.send(t, http.MethodPost, DecisionPath, h, changed, http.StatusConflict, nil)
	var audit AuditPage
	f.send(t, http.MethodGet, AuditPath, h, nil, http.StatusOK, &audit)
	if len(audit.Entries) != 1 || audit.Entries[0].ReceiptID != reviewed.Receipt.ReceiptID {
		t.Fatal("conflicting identity changed the prior receipt")
	}
	f.send(t, http.MethodGet, AuditPath, narrow, nil, http.StatusOK, &audit)
	if len(audit.Entries) != 0 {
		t.Fatal("consumer received someone else's audit")
	}
	remote := httptest.NewRequest(http.MethodGet, HealthPath, nil)
	remote.RemoteAddr = "192.0.2.9:1234"
	recorder := httptest.NewRecorder()
	f.server.service.ServeHTTP(recorder, remote)
	if recorder.Code != http.StatusForbidden {
		t.Fatal("non-loopback service peer admitted")
	}
}

func TestRuntimeCorrelationReturnsScopedPendingReceipt(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int
	}{{"indexed", 0}, {"bounded", 256}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, func(c *Config) { c.SnapshotLimit = tc.limit })
			index := slices.IndexFunc(f.Exports, func(batch DemoExport) bool { return batch.SourceID == "b-ledger" })
			if index < 0 {
				t.Fatal("missing synthetic ledger")
			}
			var document map[string]any
			if err := json.Unmarshal(f.Exports[index].Data, &document); err != nil {
				t.Fatal(err)
			}
			document["records"].([]any)[0].(map[string]any)["status"] = "pending"
			var err error
			f.Exports[index].Data, err = json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			f.pushAll(t)
			var review reviewResult[crossplatform.Report]
			f.send(t, http.MethodPost, CorrelationPath, demoConsumerHeaders(f.Demo, "reviewer-demo"), f.Query, http.StatusOK, &review)
			result := review.Result
			if result.Decision != "pending" || result.Complete || result.Counts.Outcomes != 1 || result.Counts.BusinessEffects != 1 ||
				result.Counts.Unresolved != 1 || len(result.PendingOutcomes) != 1 {
				t.Fatal("pending evidence was omitted or counted as an effect", result)
			}
			p := result.PendingOutcomes[0]
			if p.Scope.Connector != "billing-b" || p.TaskID != "worker-same" || p.TransactionID != "tx-1" || len(p.EvidenceRefs) != 1 ||
				!slices.ContainsFunc(result.Citations, func(c crossplatform.Citation) bool {
					return c.SourceID == "b-ledger" && c.Scope == p.Scope && c.ObservationRef == p.EvidenceRefs[0] && c.KnownAt.Equal(p.KnownAt)
				}) {
				t.Fatal("pending receipt did not preserve its authorized scope and citation", p)
			}
			f.send(t, http.MethodPost, CorrelationPath, demoConsumerHeaders(f.Demo, "crm-reader"), f.Query, http.StatusForbidden, nil)
		})
	}
}

func TestRuntimeReloadRevocationRollbackAndRestart(t *testing.T) {
	f := newFixture(t, nil)
	initial := cloneConfig(t, f.Config)
	h := demoConsumerHeaders(f.Demo, "reviewer-demo")
	f.send(t, http.MethodGet, StatusPath, h, nil, http.StatusOK, nil)

	revoked := cloneConfig(t, initial)
	revoked.Revision = 2
	revoked.Consumers[0].Generation = 2
	revoked.Consumers[0].Revoked = true
	f.save(t, revoked)
	f.send(t, http.MethodGet, StatusPath, h, nil, http.StatusUnauthorized, nil)
	f.save(t, initial)
	f.send(t, http.MethodGet, HealthPath, nil, nil, http.StatusServiceUnavailable, nil)

	renewed := cloneConfig(t, revoked)
	token, digest, err := demoToken()
	if err != nil {
		t.Fatal(err)
	}
	renewed.Revision = 3
	renewed.Consumers[0].Generation = 3
	renewed.Consumers[0].TokenSHA256 = digest
	renewed.Consumers[0].Revoked = false
	renewed.Consumers[0].Scopes = renewed.Consumers[0].Scopes[:1]
	renewed.Consumers[0].Capabilities = []string{CapabilityStatus}
	f.save(t, renewed)
	h[ConsumerGenerationHeader] = "3"
	f.send(t, http.MethodGet, StatusPath, h, nil, http.StatusUnauthorized, nil)
	h["Authorization"] = "Bearer " + token
	var status statusReport
	f.send(t, http.MethodGet, StatusPath, h, nil, http.StatusOK, &status)
	if len(status.Sources) != 7 {
		t.Fatal("narrowed consumer still saw other connector")
	}
	f.send(t, http.MethodPost, DecisionPath, h, f.Proposal, http.StatusForbidden, nil)

	if err := f.server.close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	f.save(t, initial)
	if stale, err := startDemoServer(f.directory); err == nil {
		_ = stale.close()
		t.Fatal("restarted against earlier operator revision")
	}
	f.save(t, renewed)
	f.server, err = startDemoServer(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	f.send(t, http.MethodGet, StatusPath, h, nil, http.StatusOK, nil)
}

func TestRuntimeBoundedEvidenceAndAuditFailClosed(t *testing.T) {
	t.Run("partial snapshot", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.SnapshotLimit = 2 })
		f.pushAll(t)
		h := demoConsumerHeaders(f.Demo, "reviewer-demo")
		var status statusReport
		f.send(t, http.MethodGet, StatusPath, h, nil, http.StatusOK, &status)
		if status.Complete {
			t.Fatal("bounded view was marked complete")
		}
		var decision reviewResult[preflight.Decision]
		f.send(t, http.MethodPost, DecisionPath, h, f.Proposal, http.StatusOK, &decision)
		if decision.Result.Decision != preflight.Hold {
			t.Fatal("allowed from truncated history")
		}
		var report reviewResult[crossplatform.Report]
		f.send(t, http.MethodPost, CorrelationPath, h, f.Query, http.StatusOK, &report)
		if report.Result.Complete || report.Result.Decision != "pending" {
			t.Fatal("truncated history presented as correlated")
		}
	})

	t.Run("audit capacity", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.MaxAuditEntries = 1 })
		h := demoConsumerHeaders(f.Demo, "reviewer-demo")
		f.send(t, http.MethodPost, DecisionPath, h, f.Proposal, http.StatusOK, nil)
		f.pushAll(t)
		f.send(t, http.MethodPost, DecisionPath, h, f.Proposal, http.StatusServiceUnavailable, nil)
		var audit AuditPage
		f.send(t, http.MethodGet, AuditPath, h, nil, http.StatusOK, &audit)
		if len(audit.Entries) != 1 || audit.Entries[0].Decision != preflight.Hold {
			t.Fatal("audit-full request replaced the existing decision")
		}
	})
}

func TestRuntimeSourceGapAndPublicationGeneration(t *testing.T) {
	f := newFixture(t, nil)
	snapshot, err := f.server.service.feed.Snapshot(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	batch := f.Exports[0]
	headers := demoProducerHeaders(f.Demo, batch.SourceID)
	headers[livefeed.SequenceHeader] = "2"
	var receipt livefeed.Receipt
	err = exchange(context.Background(), f.client, f.server.url, http.MethodPost, livefeed.PushPath,
		headers, batch.Data, http.StatusConflict, &receipt)
	if err != nil || receipt.Code != "sequence_gap" {
		t.Fatalf("expected missing sequence, got %+v %v", receipt, err)
	}
	var status statusReport
	f.send(t, http.MethodGet, StatusPath, demoConsumerHeaders(f.Demo, "reviewer-demo"), nil, http.StatusOK, &status)
	if !slices.ContainsFunc(status.Sources, func(source sourceStatus) bool {
		return source.SourceID == batch.SourceID && source.Gap && source.LastSequence == 0
	}) {
		t.Fatal("source gap was hidden or advanced the sequence")
	}
	recorder := httptest.NewRecorder()
	if f.server.service.currentEvidence(recorder, context.Background(), snapshot.Sources) ||
		recorder.Code != http.StatusConflict {
		t.Fatal("stale preflight publication was not paused")
	}
}

func TestRuntimeScopedSnapshotAndPublication(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.SnapshotLimit = 7 })
	var unrelated []DemoExport
	for _, batch := range f.Exports {
		if len(batch.SourceID) > 0 && batch.SourceID[0] == 'b' {
			unrelated = append(unrelated, batch)
			continue
		}
		if err := exchange(context.Background(), f.client, f.server.url, http.MethodPost, livefeed.PushPath,
			demoProducerHeaders(f.Demo, batch.SourceID), batch.Data, http.StatusCreated, nil); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := f.server.service.feed.SnapshotScoped(context.Background(), 7, []ingest.Scope{f.Proposal.Scope})
	if err != nil || !snapshot.Complete || len(snapshot.Batches) != 7 {
		t.Fatalf("expected seven scoped receipts: %v", err)
	}
	for _, batch := range unrelated {
		if err := exchange(context.Background(), f.client, f.server.url, http.MethodPost, livefeed.PushPath,
			demoProducerHeaders(f.Demo, batch.SourceID), batch.Data, http.StatusCreated, nil); err != nil {
			t.Fatal(err)
		}
	}
	recorder := httptest.NewRecorder()
	if !f.server.service.currentEvidence(recorder, context.Background(), snapshot.Sources) {
		t.Fatal("an unrelated source update prevented scoped publication")
	}
	var status statusReport
	h := demoConsumerHeaders(f.Demo, "reviewer-demo")
	f.send(t, http.MethodGet, StatusPath, h, nil, http.StatusOK, &status)
	if status.Complete || len(status.Sources) != 10 {
		t.Fatal("overall evidence window should be bounded")
	}
	f.send(t, http.MethodGet, StatusPath, demoConsumerHeaders(f.Demo, "crm-reader"), nil, http.StatusOK, &status)
	if !status.Complete || len(status.Sources) != 7 {
		t.Fatal("unrelated receipts consumed the scoped evidence budget")
	}
	var decision reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, h, f.Proposal, http.StatusOK, &decision)
	if decision.Result.Decision != preflight.Allow {
		t.Fatalf("scoped authorization decision: %s", decision.Result.Decision)
	}
	var report reviewResult[crossplatform.Report]
	f.send(t, http.MethodPost, CorrelationPath, h, f.Query, http.StatusOK, &report)
	if report.Result.Complete || report.Result.Decision != "pending" {
		t.Fatal("correlation with missing scoped receipts must remain pending")
	}
}

func TestRuntimeDecisionExpiresWithServiceGrants(t *testing.T) {
	for _, sourceFirst := range []bool{false, true} {
		var earliest time.Time
		f := newFixture(t, func(c *Config) {
			c.Consumers[0].ExpiresAt = c.Consumers[0].ExpiresAt.Add(-45 * time.Minute)
			earliest = c.Consumers[0].ExpiresAt
			for i, grant := range c.Feed.Grants {
				if sourceFirst && grant.SourceID == "a-ledger" {
					c.Feed.Grants[i].ExpiresAt = earliest.Add(-5 * time.Minute)
					earliest = c.Feed.Grants[i].ExpiresAt
				}
			}
		})
		f.pushAll(t)
		var decision reviewResult[preflight.Decision]
		f.send(t, http.MethodPost, DecisionPath, demoConsumerHeaders(f.Demo, "reviewer-demo"), f.Proposal, http.StatusOK, &decision)
		if decision.Result.Decision != preflight.Allow || decision.Result.ValidUntil == nil || !decision.Result.ValidUntil.Equal(earliest) {
			t.Fatalf("service authority expiration was not applied: %+v", decision.Result.ValidUntil)
		}
	}
}

func TestRuntimeLateRevocationThroughHTTPAndRestart(t *testing.T) {
	f := newFixture(t, nil)
	f.pushAll(t)
	headers := demoConsumerHeaders(f.Demo, "reviewer-demo")
	var allowed, denied reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, &allowed)
	if allowed.Result.Decision != preflight.Allow {
		t.Fatal("initial authorization should be complete")
	}
	before, err := f.server.service.feed.SnapshotScoped(context.Background(), 0, []ingest.Scope{f.Proposal.Scope})
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	for _, batch := range f.Exports {
		if batch.SourceID == "a-grants" {
			if err := json.Unmarshal(batch.Data, &payload); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if payload == nil {
		t.Fatal("missing original grant export")
	}
	now := time.Now().UTC()
	payload["batch_id"], payload["source_revision"], payload["mode"] = "a-grants-batch-2", "grants-v2", "delta"
	payload["started_at"], payload["ended_at"] = now.Add(-time.Second), now
	payload["records"] = []map[string]any{{
		"event_id": "late-withdrawal", "task_id": f.Proposal.TaskID, "authorization_id": f.Proposal.AuthorizationID,
		"decision": "revoked", "observed_at": now.Add(-time.Minute),
	}}
	producer := demoProducerHeaders(f.Demo, "a-grants")
	producer[livefeed.SequenceHeader] = "2"
	var receipt livefeed.Receipt
	f.send(t, http.MethodPost, livefeed.PushPath, producer, payload, http.StatusCreated, &receipt)
	if receipt.Code != "accepted" || receipt.Sequence != 2 {
		t.Fatal("late revocation did not have its own receipt")
	}
	recorder := httptest.NewRecorder()
	if f.server.service.currentEvidence(recorder, context.Background(), before.Sources) || recorder.Code != http.StatusConflict {
		t.Fatal("an old authorization snapshot remained current after revocation")
	}
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, &denied)
	if denied.Result.Decision != preflight.Deny || !slices.Contains(denied.Result.Reasons, "authorization_revoked") ||
		denied.Result.DecisionID == allowed.Result.DecisionID {
		t.Fatal("the same proposal was not re-evaluated after late revocation")
	}
	if err := f.server.close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	f.server, err = startDemoServer(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	var restarted reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, &restarted)
	if restarted.Result.Decision != preflight.Deny || restarted.Result.DecisionID != denied.Result.DecisionID {
		t.Fatal("restart lost the late revocation decision")
	}
	var audit AuditPage
	f.send(t, http.MethodGet, AuditPath, headers, nil, http.StatusOK, &audit)
	if len(audit.Entries) != 3 || audit.Entries[0].Decision != preflight.Deny || audit.Entries[2].ReceiptID != allowed.Receipt.ReceiptID {
		t.Fatal("revoked action lost its earlier authorization history")
	}
}

func TestRuntimeControlHistoryAndMatchingStores(t *testing.T) {
	demo, err := NewDemo(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	previous, err := nextControl(controlRecord{}, demo.Config)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("same revision changed", func(t *testing.T) {
		config := cloneConfig(t, demo.Config)
		config.MaxAuditEntries++
		if _, err := nextControl(previous, config); err == nil {
			t.Fatal("changed config under existing revision")
		}
	})
	t.Run("old credential reused", func(t *testing.T) {
		config := cloneConfig(t, demo.Config)
		_, digest, err := demoToken()
		if err != nil {
			t.Fatal(err)
		}
		config.Revision = 2
		config.Consumers[0].Generation = 2
		config.Consumers[0].TokenSHA256 = digest
		next, err := nextControl(previous, config)
		if err != nil {
			t.Fatal(err)
		}
		config.Revision = 3
		config.Consumers[0].Generation = 3
		config.Consumers[0].TokenSHA256 = demo.Config.Consumers[0].TokenSHA256
		if _, err := nextControl(next, config); err == nil {
			t.Fatal("old digest reactivated")
		}
	})
	t.Run("rewritten mapping", func(t *testing.T) {
		config := cloneConfig(t, demo.Config)
		config.Revision++
		config.Mappings[0].Mappings[0].NativeTaskID = "different-task"
		if _, err := nextControl(previous, config); err == nil {
			t.Fatal("rewrote earlier mapping evidence")
		}
	})
	t.Run("unpaired state", func(t *testing.T) {
		f := newFixture(t, nil)
		if err := f.server.close(); err != nil {
			t.Fatal(err)
		}
		f.server = nil
		path := filepath.Join(f.directory, "state")
		if err := os.Rename(filepath.Join(path, "runtime-control.db"), filepath.Join(path, "saved-control.db")); err != nil {
			t.Fatal(err)
		}
		if service, err := Open(path, filepath.Join(f.directory, "config.json")); err == nil {
			_ = service.Close()
			t.Fatal("opened unpaired runtime evidence")
		}
	})
	t.Run("different instance with same config", func(t *testing.T) {
		f := newFixture(t, nil)
		f.pushAll(t)
		if err := f.server.close(); err != nil {
			t.Fatal(err)
		}
		f.server = nil
		other := t.TempDir()
		config := filepath.Join(f.directory, "config.json")
		service, err := Open(other, config)
		if err != nil {
			t.Fatal(err)
		}
		if err := service.Close(); err != nil {
			t.Fatal(err)
		}
		state := filepath.Join(f.directory, "state")
		events := filepath.Join(state, "runtime-events.db")
		saved := filepath.Join(state, "saved-events.db")
		if err := os.Rename(events, saved); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(other, "runtime-events.db"), events); err != nil {
			t.Fatal(err)
		}
		if service, err := Open(state, config); err == nil {
			_ = service.Close()
			t.Fatal("paired state with a different receiver instance was accepted")
		}
		if err := os.Rename(events, filepath.Join(other, "runtime-events.db")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(saved, events); err != nil {
			t.Fatal(err)
		}
		f.server, err = startDemoServer(f.directory)
		if err != nil {
			t.Fatal(err)
		}
		var decision reviewResult[preflight.Decision]
		f.send(t, http.MethodPost, DecisionPath, demoConsumerHeaders(f.Demo, "reviewer-demo"), f.Proposal, http.StatusOK, &decision)
		if decision.Result.Decision != preflight.Allow {
			t.Fatal("restored original instance changed its decision")
		}
	})
}
