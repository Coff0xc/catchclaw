package runtimeapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func seedAuditReceipts(t *testing.T, f *integrationFixture, consumer string, scope ingest.Scope, start, count int) []AuditEntry {
	t.Helper()
	entries := make([]AuditEntry, 0, count)
	err := f.server.service.control.db.Update(func(tx *bolt.Tx) error {
		for i := start; i < start+count; i++ {
			subject := fmt.Sprintf("audit-subject-%d", i)
			entry := AuditEntry{Kind: "review", ConsumerID: consumer, Scopes: []ingest.Scope{scope},
				At: time.Now().UTC(), ConfigRevision: 1, SubjectRef: subject, Decision: "hold",
				ResultRef: evidence.HashBytes([]byte(subject))}
			if err := appendAuditTx(tx, &entry, "", f.Config.MaxAuditEntries); err != nil {
				return err
			}
			entries = append(entries, entry)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestRuntimeAuditContinuationStableAndPersonal(t *testing.T) {
	f := newFixture(t, nil)
	grant, _ := f.Config.consumer("reviewer-demo")
	if len(grant.Scopes) == 0 {
		t.Fatal("missing demo scopes")
	}
	seedAuditReceipts(t, f, "crm-reader", grant.Scopes[0], 300, 1)
	prior := seedAuditReceipts(t, f, grant.ID, grant.Scopes[0], 0, 105)
	h := demoConsumerHeaders(f.Demo, grant.ID)
	other := demoConsumerHeaders(f.Demo, "crm-reader")
	var page auditPageResponse
	f.send(t, http.MethodPost, AuditPagePath, nil, auditPageRequest{}, http.StatusUnauthorized, nil)
	f.send(t, http.MethodPost, AuditPagePath, h, auditPageRequest{Limit: 101}, http.StatusBadRequest, nil)
	f.send(t, http.MethodPost, AuditPagePath, h, json.RawMessage("null"), http.StatusBadRequest, nil)
	f.send(t, http.MethodPost, AuditPagePath, h, auditPageRequest{Limit: 40}, http.StatusOK, &page)
	if page.Schema != auditPageSchema || len(page.Entries) != 40 || page.Continuation == "" {
		t.Fatalf("unexpected first page: %+v", page)
	}
	firstToken := page.Continuation
	// A caller using another authenticated identity cannot replay the token.
	f.send(t, http.MethodPost, AuditPagePath, other, auditPageRequest{Continuation: firstToken}, http.StatusConflict, nil)
	f.send(t, http.MethodPost, AuditPagePath, h, auditPageRequest{Continuation: firstToken + "="}, http.StatusConflict, nil)
	changed := byte('A')
	if firstToken[0] == changed {
		changed = 'B'
	}
	f.send(t, http.MethodPost, AuditPagePath, h, auditPageRequest{Continuation: string(changed) + firstToken[1:]}, http.StatusConflict, nil)
	f.send(t, http.MethodPost, AuditPagePath, h, map[string]any{"consumer_id": "crm-reader"}, http.StatusBadRequest, nil)
	seedAuditReceipts(t, f, grant.ID, grant.Scopes[0], 105, 1)
	var seen []AuditEntry
	for {
		seen = append(seen, page.Entries...)
		if page.Continuation == "" {
			break
		}
		if len(seen) > len(prior) {
			t.Fatal("audit page walk failed to advance")
		}
		request := auditPageRequest{Limit: 40, Continuation: page.Continuation}
		page = auditPageResponse{}
		f.send(t, http.MethodPost, AuditPagePath, h, request, http.StatusOK, &page)
	}
	if len(seen) != len(prior) {
		t.Fatalf("got %d of %d original receipts", len(seen), len(prior))
	}
	for i, entry := range seen {
		if entry.ReceiptID != prior[len(prior)-1-i].ReceiptID || entry.ConsumerID != grant.ID {
			t.Fatalf("receipt %d changed or crossed scope", i)
		}
	}
	var legacy AuditPage
	f.send(t, http.MethodGet, AuditPath, h, nil, http.StatusOK, &legacy)
	if len(legacy.Entries) != maxAuditRead || !legacy.Truncated || legacy.Entries[0].SubjectRef != "audit-subject-105" {
		t.Fatal("legacy first page changed")
	}
	if err := f.server.close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	var err error
	f.server, err = startDemoServer(f.directory)
	if err != nil {
		t.Fatal(err)
	}
	f.send(t, http.MethodPost, AuditPagePath, h, auditPageRequest{Continuation: firstToken}, http.StatusConflict, nil)
	page = auditPageResponse{}
	f.send(t, http.MethodPost, AuditPagePath, h, auditPageRequest{Limit: 1}, http.StatusOK, &page)
	if len(page.Entries) != 1 || page.Entries[0].ReceiptID != legacy.Entries[0].ReceiptID {
		t.Fatal("restart changed durable receipt")
	}
}

func TestRuntimeAuditContinuationAcrossFilteredHistory(t *testing.T) {
	f := newFixture(t, nil)
	grant, _ := f.Config.consumer("reviewer-demo")
	if len(grant.Scopes) < 2 {
		t.Fatal("demo does not have two scopes")
	}
	h := demoConsumerHeaders(f.Demo, grant.ID)
	visible := seedAuditReceipts(t, f, grant.ID, grant.Scopes[0], 0, 1)
	seedAuditReceipts(t, f, grant.ID, grant.Scopes[1], 1, maxAuditScan+1)
	var oldView auditPageResponse
	f.send(t, http.MethodPost, AuditPagePath, h, auditPageRequest{Limit: 1}, http.StatusOK, &oldView)
	if oldView.Continuation == "" {
		t.Fatal("missing continuation on original view")
	}
	next := cloneConfig(t, f.Config)
	next.Revision++
	token, digest, err := demoToken()
	if err != nil {
		t.Fatal(err)
	}
	for i := range next.Consumers {
		if next.Consumers[i].ID == grant.ID {
			next.Consumers[i].Generation++
			next.Consumers[i].TokenSHA256 = digest
			next.Consumers[i].Scopes = grant.Scopes[:1]
			next.Consumers[i].Capabilities = []string{CapabilityAudit}
		}
	}
	f.save(t, next)
	f.send(t, http.MethodPost, AuditPagePath, h, auditPageRequest{Continuation: oldView.Continuation}, http.StatusUnauthorized, nil)
	h[ConsumerGenerationHeader] = fmt.Sprint(grant.Generation + 1)
	h["Authorization"] = "Bearer " + token
	f.send(t, http.MethodPost, AuditPagePath, h, auditPageRequest{Continuation: oldView.Continuation}, http.StatusConflict, nil)
	var page auditPageResponse
	f.send(t, http.MethodPost, AuditPagePath, h, auditPageRequest{}, http.StatusOK, &page)
	if len(page.Entries) != 0 || page.Continuation == "" {
		t.Fatal("bounded scan must continue with no visible entries")
	}
	request := auditPageRequest{Continuation: page.Continuation}
	page = auditPageResponse{}
	f.send(t, http.MethodPost, AuditPagePath, h, request, http.StatusOK, &page)
	if len(page.Entries) != 1 || page.Entries[0].ReceiptID != visible[0].ReceiptID || page.Continuation != "" {
		t.Fatal("narrowed walk lost a visible receipt or exposed filtered history")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := f.server.service.control.scanAuditContinuation(ctx, grant, ^uint64(0), 1); err == nil {
		t.Fatal("cancelled audit scan completed")
	}
}
