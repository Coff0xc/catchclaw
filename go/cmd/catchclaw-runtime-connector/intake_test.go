package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
)

// This test calls the existing intake handler in memory. It does not create
// an HTTP server, use a network client or issue any production credential.
func TestProjectionThroughLocalIntake(t *testing.T) {
	root := workspace(t)
	payload := projected(t, root, "clean.json")
	retry := projected(t, root, "clean-replay.json")
	policyRaw, err := root.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ingest.ParsePolicy(policyRaw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	token := strings.Repeat("unit-synthetic-", 4)
	digest := sha256.Sum256([]byte(token))
	grant := livefeed.Grant{SourceID: policy.Sources[0].ID, Generation: 1, TokenSHA256: hex.EncodeToString(digest[:]), NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	cfg := livefeed.Config{Policy: policy, Grants: []livefeed.Grant{grant}}
	path := filepath.Join(t.TempDir(), "synthetic.db")
	store, err := livefeed.Open(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	post := func(body []byte, sequence, gen int, status int, code string) livefeed.Receipt {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, livefeed.PushPath, bytes.NewReader(body))
		req.RemoteAddr = "127.0.0.1:3000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set(livefeed.SourceHeader, grant.SourceID)
		req.Header.Set(livefeed.GenerationHeader, strconv.Itoa(gen))
		req.Header.Set(livefeed.SequenceHeader, strconv.Itoa(sequence))
		w := httptest.NewRecorder()
		store.Handler().ServeHTTP(w, req)
		var rec livefeed.Receipt
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), &rec) != nil || rec.Code != code || strings.Contains(w.Body.String(), token) {
			t.Fatalf("wanted %d %s, got %d %s", status, code, w.Code, rec.Code)
		}
		return rec
	}
	post(bytes.Replace(payload, []byte("demo-eu"), []byte("other-eu"), 1), 1, 1, 403, "tenant_mismatch")
	accepted := post(payload, 1, 1, 201, "accepted")
	replayed := post(retry, 1, 1, 200, "replayed")
	if !replayed.ReceivedAt.Equal(accepted.ReceivedAt) {
		t.Fatal("redelivery acquired a second receipt")
	}
	post(retry, 2, 1, 409, "batch_conflict")
	snap, err := store.Snapshot(t.Context(), 4)
	if err != nil || snap.Validate(policy) != nil || !snap.Complete || len(snap.Batches) != 1 || len(snap.Batches[0].Batch.Observations) != 2 || snap.Sources[0].LastSequence != 1 {
		t.Fatal("receiver progress or event count changed")
	}
	for _, obs := range snap.Batches[0].Batch.Observations {
		if !obs.IngestedAt.Equal(accepted.ReceivedAt) || obs.Kind != ingest.ToolCallKind || bytes.Contains(obs.Facts, []byte("PRIVATE-FIXTURE")) {
			t.Fatal("intake retained private data, a different evidence type or the wrong receipt time")
		}
	}
	cfg.Grants[0].Generation++
	cfg.Grants[0].Revoked = true
	if err := store.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	post(payload, 1, 2, 403, "grant_revoked")
	snap, err = store.Snapshot(t.Context(), 4)
	if err != nil || snap.Sources[0].Active || len(snap.Batches) != 0 {
		t.Fatal("retired source remained visible")
	}
}
