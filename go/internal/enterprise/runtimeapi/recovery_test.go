package runtimeapi

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
)

// The test copies only the stopped instance's matching files. The demo
// credential file and original source receipts stay outside the restored state.
func copyStoppedRuntime(t *testing.T, source, destination string, files []string) {
	t.Helper()
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(destination, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		raw, err := os.ReadFile(filepath.Join(source, file))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(destination, file), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRuntimeStoppedBackupRestoreReconcilesIndependentReceipts(t *testing.T) {
	f := newFixture(t, nil)
	headers := demoConsumerHeaders(f.Demo, "reviewer-demo")
	producerReceipts := make(map[string]livefeed.Receipt)
	for _, batch := range f.Exports {
		var receipt livefeed.Receipt
		if err := exchange(context.Background(), f.client, f.server.url, http.MethodPost, livefeed.PushPath,
			demoProducerHeaders(f.Demo, batch.SourceID), batch.Data, http.StatusCreated, &receipt); err != nil {
			t.Fatal(err)
		}
		if receipt.Code != "accepted" || receipt.Sequence != 1 || receipt.ReceivedAt.IsZero() {
			t.Fatal("missing independent producer receipt")
		}
		producerReceipts[batch.SourceID] = receipt
	}
	var original reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, &original)
	if original.Result.Decision != preflight.Allow {
		t.Fatal("expected complete synthetic initial review")
	}

	// Freeze a genuine older coordinated copy before later evidence arrives.
	stateFiles := []string{"config.json", filepath.Join("state", "runtime-control.db"), filepath.Join("state", "runtime-events.db")}
	stop := func() {
		t.Helper()
		if err := f.server.close(); err != nil {
			t.Fatal(err)
		}
		f.server = nil
	}
	start := func(directory string) {
		t.Helper()
		var err error
		f.server, err = startDemoServer(directory)
		if err != nil {
			t.Fatal(err)
		}
		f.send(t, http.MethodGet, ReadyPath, nil, nil, http.StatusOK, nil)
	}
	backupRoot := t.TempDir()
	older := filepath.Join(backupRoot, "older")
	current := filepath.Join(backupRoot, "current")
	stop()
	copyStoppedRuntime(t, f.directory, older, stateFiles)
	start(f.directory)

	var withdrawal map[string]any
	for _, batch := range f.Exports {
		if batch.SourceID == "a-grants" {
			if err := json.Unmarshal(batch.Data, &withdrawal); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if withdrawal == nil {
		t.Fatal("original synthetic grant is missing")
	}
	now := time.Now().UTC()
	withdrawal["batch_id"], withdrawal["source_revision"], withdrawal["mode"] = "backup-grants-2", "grants-v2", "delta"
	withdrawal["started_at"], withdrawal["ended_at"] = now.Add(-time.Second), now
	withdrawal["records"] = []map[string]any{{
		"event_id": "backup-withdrawal", "task_id": f.Proposal.TaskID, "authorization_id": f.Proposal.AuthorizationID,
		"decision": "revoked", "observed_at": now.Add(-time.Minute),
	}}
	producer := demoProducerHeaders(f.Demo, "a-grants")
	producer[livefeed.SequenceHeader] = "2"
	var withdrawalReceipt livefeed.Receipt
	f.send(t, http.MethodPost, livefeed.PushPath, producer, withdrawal, http.StatusCreated, &withdrawalReceipt)
	if withdrawalReceipt.Code != "accepted" || withdrawalReceipt.Sequence != 2 || withdrawalReceipt.ReceivedAt.IsZero() {
		t.Fatal("missing independent withdrawal receipt")
	}
	producerReceipts["a-grants"] = withdrawalReceipt
	var denied reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, &denied)
	if denied.Result.Decision != preflight.Deny || !slices.Contains(denied.Result.Reasons, "authorization_revoked") {
		t.Fatal("withdrawal was not reflected in the latest decision")
	}
	var recordedStatus statusReport
	f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusOK, &recordedStatus)
	var recordedAudit AuditPage
	f.send(t, http.MethodGet, AuditPath, headers, nil, http.StatusOK, &recordedAudit)
	if len(recordedAudit.Entries) != 2 || recordedAudit.Truncated ||
		recordedAudit.Entries[0].ReceiptID != denied.Receipt.ReceiptID || recordedAudit.Entries[1].ReceiptID != original.Receipt.ReceiptID {
		t.Fatal("expected both independently retained review receipts")
	}
	stop()
	copyStoppedRuntime(t, f.directory, current, stateFiles)

	// Reconcile against the producer's sequence and receipt time, the scoped
	// configuration/generation and reviewer history retained outside the copy.
	check := func() (bool, bool) {
		t.Helper()
		var status statusReport
		var audit AuditPage
		f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusOK, &status)
		f.send(t, http.MethodGet, AuditPath, headers, nil, http.StatusOK, &audit)
		match := status.TenantID == recordedStatus.TenantID && status.Region == recordedStatus.Region &&
			status.ConfigRevision == recordedStatus.ConfigRevision && status.Generation == recordedStatus.Generation &&
			status.Complete && len(status.Sources) == len(producerReceipts)
		for _, source := range status.Sources {
			receipt, exists := producerReceipts[source.SourceID]
			if !exists || !source.Active || source.Gap || source.LastSequence != receipt.Sequence || !source.LastReceivedAt.Equal(receipt.ReceivedAt) {
				match = false
			}
		}
		return match, reflect.DeepEqual(audit, recordedAudit)
	}
	start(older)
	// The older copy is structurally healthy. An independent reconciliation
	// is needed to establish which point in time it actually restores.
	if sourceMatch, auditMatch := check(); sourceMatch || auditMatch {
		t.Fatal("older coordinated backup unexpectedly matched the latest evidence")
	}
	stop()
	start(current)
	if sourceMatch, auditMatch := check(); !sourceMatch || !auditMatch {
		t.Fatal("matching backup failed independent receipt reconciliation")
	}
	var replay livefeed.Receipt
	f.send(t, http.MethodPost, livefeed.PushPath, producer, withdrawal, http.StatusOK, &replay)
	if replay.Code != "replayed" || replay.Sequence != withdrawalReceipt.Sequence || !replay.ReceivedAt.Equal(withdrawalReceipt.ReceivedAt) {
		t.Fatal("restored copy changed the independently recorded producer receipt")
	}
	if sourceMatch, auditMatch := check(); !sourceMatch || !auditMatch {
		t.Fatal("exact retry changed restored evidence or audit")
	}
	var restored reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, &restored)
	if restored.Result.Decision != preflight.Deny || restored.Result.DecisionID != denied.Result.DecisionID || restored.Receipt.ResultRef != denied.Receipt.ResultRef {
		t.Fatal("restored review did not preserve the latest synthetic conclusion")
	}
	stop()
	// The restore rehearsal wrote a new review only in its isolated copy.
	start(f.directory)
	if sourceMatch, auditMatch := check(); !sourceMatch || !auditMatch {
		t.Fatal("isolated restore rehearsal changed the original instance")
	}
}
