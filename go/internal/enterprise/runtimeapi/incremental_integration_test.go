package runtimeapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
)

func TestContinuousRuntimeReviewBeyondRawSnapshot(t *testing.T) {
	f := newFixture(t, nil)
	f.pushAll(t)
	headers := demoConsumerHeaders(f.Demo, "reviewer-demo")
	var initial reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, &initial)
	if initial.Result.Decision != preflight.Allow || initial.Result.UsedMinor == nil {
		t.Fatal("small complete history should allow the proposal")
	}
	scopes := []ingest.Scope{f.Proposal.Scope}
	raw, err := f.server.service.feed.SnapshotScoped(context.Background(), 0, scopes)
	if err != nil || !raw.Complete {
		t.Fatal("complete reference unavailable", err)
	}
	legacy := preflight.EvaluateBounded(raw, scopedPolicy(f.Config.Feed.Policy, scopes), f.Proposal, raw.CapturedAt,
		time.Duration(f.Config.MaxSourceAgeSeconds)*time.Second, f.Config.Consumers[0].ExpiresAt)
	if legacy.Decision != initial.Result.Decision || legacy.UsedMinor == nil || *legacy.UsedMinor != *initial.Result.UsedMinor || legacy.Transactions != initial.Result.Transactions {
		t.Fatal("initial projection differs from complete raw reference")
	}
	var directory map[string]any
	var withdrawal map[string]any
	for _, batch := range f.Exports {
		switch batch.SourceID {
		case "a-directory":
			if err := json.Unmarshal(batch.Data, &directory); err != nil {
				t.Fatal(err)
			}
		case "a-grants":
			if err := json.Unmarshal(batch.Data, &withdrawal); err != nil {
				t.Fatal(err)
			}
		}
	}
	if directory == nil || withdrawal == nil {
		t.Fatal("missing demo exports")
	}
	producer := demoProducerHeaders(f.Demo, "a-directory")
	// Each batch has its own intake identity while restating the same full
	// source window and event IDs, an ordinary native snapshot refresh.
	for seq := 2; seq <= 270; seq++ {
		directory["batch_id"] = fmt.Sprintf("a-directory-batch-%d", seq)
		producer[livefeed.SequenceHeader] = strconv.Itoa(seq)
		var receipt livefeed.Receipt
		f.send(t, http.MethodPost, livefeed.PushPath, producer, directory, http.StatusCreated, &receipt)
		if receipt.Code != "accepted" || receipt.Sequence != uint64(seq) {
			t.Fatal("source receipt did not advance")
		}
	}
	var status statusReport
	f.send(t, http.MethodGet, StatusPath, demoConsumerHeaders(f.Demo, "crm-reader"), nil, http.StatusOK, &status)
	if status.Complete || status.PreflightMode != "incremental" {
		t.Fatal("raw bounded snapshot falsely marked complete")
	}
	var long reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, &long)
	if long.Result.Decision != initial.Result.Decision || long.Result.UsedMinor == nil ||
		*long.Result.UsedMinor != *initial.Result.UsedMinor || long.Result.Transactions != initial.Result.Transactions {
		t.Fatalf("incremental decision differs from complete reference: %s", long.Result.Decision)
	}
	var covered bool
	for _, prefix := range long.Result.Coverage {
		if prefix.SourceID == "a-directory" && prefix.ThroughSequence == 270 {
			covered = true
		}
	}
	if !covered {
		t.Fatal("incremental prefix witness missing")
	}
	if err := f.server.close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	f.server, err = startDemoServer(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	var restored reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, &restored)
	if restored.Result.DecisionID != long.Result.DecisionID || restored.Result.Decision != preflight.Allow {
		t.Fatal("checkpoint restart altered unchanged evidence")
	}
	now := time.Now().UTC()
	withdrawal["batch_id"], withdrawal["source_revision"], withdrawal["mode"] = "a-grants-late-2", "grants-v2", "delta"
	withdrawal["started_at"], withdrawal["ended_at"] = now.Add(-time.Second), now
	withdrawal["records"] = []map[string]any{{"event_id": "late-withdrawal", "task_id": f.Proposal.TaskID,
		"authorization_id": f.Proposal.AuthorizationID, "decision": "revoked", "observed_at": now.Add(-time.Minute)}}
	producer = demoProducerHeaders(f.Demo, "a-grants")
	producer[livefeed.SequenceHeader] = "2"
	f.send(t, http.MethodPost, livefeed.PushPath, producer, withdrawal, http.StatusCreated, nil)
	var denied reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, &denied)
	if denied.Result.Decision != preflight.Deny {
		t.Fatal("incremental path missed late authorization withdrawal")
	}
	config := cloneConfig(t, f.Config)
	config.Revision++
	config.SnapshotLimit = 256
	f.save(t, config)
	var bounded reviewResult[preflight.Decision]
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, &bounded)
	if bounded.Result.Decision != preflight.Hold || len(bounded.Result.Coverage) != 0 {
		t.Fatal("explicit raw snapshot limit was overridden")
	}
}
