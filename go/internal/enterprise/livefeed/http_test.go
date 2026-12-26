package livefeed

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
)

var fixed = time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

func token(id string) string { return strings.Repeat("synthetic-", 4) + id }

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func fixture(at time.Time) Config {
	c := Config{Policy: ingest.Policy{Schema: ingest.PolicySchema, TenantID: "local", Region: "eu-demo", Purpose: ingest.RuntimePurpose, DataClass: "synthetic"}}
	for _, id := range []string{"alpha", "beta"} {
		c.Policy.Sources = append(c.Policy.Sources, ingest.Source{ID: id, Schema: ingest.DirectorySchema, Scope: ingest.Scope{Environment: "prod-sim", Connector: id}})
		c.Grants = append(c.Grants, Grant{SourceID: id, Generation: 1, TokenSHA256: digest(token(id)), NotBefore: at.Add(-time.Hour), ExpiresAt: at.Add(time.Hour)})
	}
	return c
}

func body(id string, n int) string {
	return fmt.Sprintf(`{"schema":"catchclaw.agent-directory-export/v1","tenant_id":"local","region":"eu-demo","source_id":%q,
    "scope":{"environment":"prod-sim","connector":%q},"data_class":"synthetic","batch_id":"batch-%d",
    "source_revision":"r1","mode":"delta","page":{"number":1,"total":1},
    "started_at":"2025-01-01T00:00:00Z","ended_at":"2025-01-01T00:01:00Z",
    "records":[{"event_id":"directory-%d","observed_at":"2025-01-01T00:00:00Z","deployment_id":"d-%d","asset_ref":"agent:sample"}]}`, id, id, n, n, n)
}

func openTest(t *testing.T, path string, c Config, now func() time.Time) *Store {
	t.Helper()
	s, err := open(path, c, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func view(t *testing.T, s *Store, n int) runtimeview.Snapshot {
	t.Helper()
	snap, err := s.Snapshot(t.Context(), n)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.Generation(t.Context())
	if err != nil || g != snap.Generation {
		t.Fatalf("generation=%d snapshot=%d error=%v", g, snap.Generation, err)
	}
	return snap
}

func headers(h http.Header, id string, seq int) {
	h.Set("Content-Type", "application/json")
	h.Set("Authorization", "Bearer "+token(id))
	h.Set(SourceHeader, id)
	h.Set(GenerationHeader, "1")
	h.Set(SequenceHeader, strconv.Itoa(seq))
}

func post(ctx context.Context, server *httptest.Server, id string, seq int, data string) (int, Receipt, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+PushPath, strings.NewReader(data))
	if err != nil {
		return 0, Receipt{}, err
	}
	headers(req.Header, id, seq)
	response, err := server.Client().Do(req)
	if err != nil {
		return 0, Receipt{}, err
	}
	defer response.Body.Close()
	var receipt Receipt
	d := json.NewDecoder(response.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&receipt); err != nil {
		return 0, Receipt{}, err
	}
	if response.Header.Get("Cache-Control") != "no-store" || d.Decode(&struct{}{}) != io.EOF {
		return 0, Receipt{}, fmt.Errorf("unexpected HTTP envelope")
	}
	return response.StatusCode, receipt, nil
}

func TestLoopbackSequenceRecovery(t *testing.T) {
	cfg := fixture(time.Now())
	path := filepath.Join(t.TempDir(), "intake.db")
	s, err := Open(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	send := func(id string, n int, data string, status int, code string) Receipt {
		t.Helper()
		got, r, err := post(t.Context(), server, id, n, data)
		if err != nil || got != status || r.Code != code {
			t.Fatalf("got %d %+v %v, want %d %s", got, r, err, status, code)
		}
		return r
	}
	first := body("alpha", 1)
	before := time.Now()
	receipt := send("alpha", 1, first, 201, "accepted")
	if receipt.Sequence != 1 || receipt.ReceivedAt.Before(before) || receipt.ReceivedAt.After(time.Now()) {
		t.Fatal("receiver time lost")
	}
	if got := send("alpha", 1, "\n"+first+" ", 200, "replayed"); got.ReceivedAt != receipt.ReceivedAt {
		t.Fatal("replay restamped")
	}
	send("alpha", 1, body("alpha", 2), 409, "sequence_conflict")
	send("alpha", 2, first, 409, "batch_conflict")
	changed := strings.NewReplacer("batch-1", "batch-2", "agent:sample", "agent:other").Replace(first)
	send("alpha", 2, changed, 409, "observation_conflict")
	if snap := view(t, s, 0); snap.Generation != 2 || len(snap.Batches) != 1 {
		t.Fatal("rejection changed progress")
	}
	skipped := body("alpha", 3)
	if got := send("alpha", 3, skipped, 409, "sequence_gap"); got.NextSequence != 2 || !got.ReceivedAt.IsZero() {
		t.Fatal("skipped delivery acknowledged")
	}
	send("alpha", 3, skipped, 409, "sequence_gap")
	send("beta", 1, body("beta", 1), 201, "accepted")
	snap := view(t, s, 0)
	if snap.Generation != 4 || len(snap.Batches) != 2 || !snap.Complete || !snap.Sources[0].Gap ||
		snap.Sources[0].LastSequence != 1 || snap.Sources[1].Gap || snap.Sources[1].LastSequence != 1 {
		t.Fatal("source progress crossed a gap")
	}
	snap.Batches[0].Batch.Observations[0].Facts[0] = '!'
	server.Close()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte(token("alpha"))) || bytes.Contains(raw, []byte(cfg.Grants[0].TokenSHA256)) ||
		bytes.Contains(raw, []byte("batch-3")) {
		t.Fatal("unexpected credential or skipped content persisted")
	}
	s = openTest(t, path, cfg, time.Now)
	server = httptest.NewServer(s.Handler())
	defer server.Close()
	if got := send("alpha", 1, first, 200, "replayed"); got.ReceivedAt != receipt.ReceivedAt {
		t.Fatal("receipt changed across restart")
	}
	if snap = view(t, s, 0); snap.Generation != 4 || !snap.Sources[0].Gap {
		t.Fatal("lost durable gap")
	}
	late := strings.Replace(body("alpha", 2), `"observed_at":"2025`, `"observed_at":"2024`, 1)
	second := send("alpha", 2, late, 201, "accepted")
	if !view(t, s, 0).Sources[0].Gap {
		t.Fatal("skipped payload was never resent")
	}
	send("alpha", 3, skipped, 201, "accepted")
	snap = view(t, s, 0)
	if len(snap.Batches) != 4 || !snap.Complete || snap.Sources[0].Gap || snap.Generation != 6 {
		t.Fatal("recovery incomplete")
	}
	item := snap.Batches[2].Batch.Observations[0]
	if item.ObservedAt.Year() != 2024 || !item.IngestedAt.Equal(second.ReceivedAt) || snap.Batches[2].Sequence != 2 {
		t.Fatal("business and receipt clocks merged")
	}
	partial := view(t, s, 2)
	if partial.Complete || len(partial.Batches) != 2 || partial.Batches[0].Sequence != 2 || partial.Batches[1].Sequence != 3 ||
		partial.Generation != snap.Generation {
		t.Fatal("truncated snapshot mislabeled or out of order")
	}
}

func TestConcurrentLoopbackReplay(t *testing.T) {
	s := openTest(t, filepath.Join(t.TempDir(), "same.db"), fixture(fixed), func() time.Time { return fixed })
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	const clients = 20
	var done sync.WaitGroup
	results := make(chan string, clients)
	for range clients {
		done.Go(func() {
			status, r, err := post(t.Context(), server, "alpha", 1, body("alpha", 1))
			if err != nil || status != 200 && status != 201 || !r.ReceivedAt.Equal(fixed) {
				t.Errorf("unexpected delivery %d %v", status, err)
			}
			results <- r.Code
		})
	}
	done.Wait()
	close(results)
	counts := map[string]int{}
	for code := range results {
		counts[code]++
	}
	if counts["accepted"] != 1 || counts["replayed"] != clients-1 || view(t, s, 0).Generation != 2 {
		t.Fatalf("receipts %v", counts)
	}
	t.Logf("loopback requests=%d accepted=%d replayed=%d", clients, counts["accepted"], counts["replayed"])
}

func request(id string, seq int, data string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, PushPath, strings.NewReader(data))
	r.RemoteAddr = "127.0.0.1:41970"
	headers(r.Header, id, seq)
	return r
}

func invoke(t *testing.T, s *Store, r *http.Request, status int, code string) Receipt {
	t.Helper()
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var out Receipt
	if w.Code != status || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Code != code {
		t.Fatalf("got %d %q, want %d %q", w.Code, out.Code, status, code)
	}
	if strings.Contains(w.Body.String(), "synthetic-") || strings.Contains(w.Body.String(), "agent:") {
		t.Fatal("response leaked input")
	}
	return out
}

func TestProducerBoundary(t *testing.T) {
	s := openTest(t, filepath.Join(t.TempDir(), "bounded.db"), fixture(fixed), func() time.Time { return fixed })
	tests := []struct {
		change func(*http.Request)
		status int
		code   string
	}{
		{func(r *http.Request) { r.Method = http.MethodGet }, 405, "post_required"},
		{func(r *http.Request) { r.RemoteAddr = "192.0.2.1:1234" }, 403, "local_only"},
		{func(r *http.Request) { r.URL.RawQuery = "ignored=1" }, 404, "unknown_route"},
		{func(r *http.Request) { r.Header.Del("Authorization") }, 401, "invalid_credentials"},
		{func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+token("alpha")) }, 401, "invalid_credentials"},
		{func(r *http.Request) { r.Header.Set(SourceHeader, "beta") }, 401, "invalid_credentials"},
		{func(r *http.Request) { r.Header.Set(GenerationHeader, "2") }, 403, "stale_grant"},
		{func(r *http.Request) { r.Header.Set(SequenceHeader, "01") }, 400, "invalid_sequence"},
		{func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415, "json_required"},
		{func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, 415, "json_required"},
		{func(r *http.Request) { r.ContentLength++ }, 400, "incomplete_body"},
	}
	for _, tc := range tests {
		r := request("alpha", 4, body("alpha", 4))
		tc.change(r)
		invoke(t, s, r, tc.status, tc.code)
	}
	large := strings.Repeat(" ", ingest.MaxRuntimeBytes+1)
	for _, size := range []int64{int64(len(large)), -1} {
		r := request("alpha", 4, large)
		r.ContentLength = size
		invoke(t, s, r, 413, "input_too_large")
	}
	invoke(t, s, request("alpha", 4, body("beta", 4)), 403, "source_mismatch")
	invoke(t, s, request("alpha", 4, strings.Replace(body("alpha", 4), "local", "other", 1)), 403, "tenant_mismatch")
	invoke(t, s, request("alpha", 4, strings.Replace(body("alpha", 4), "eu-demo", "other", 1)), 403, "region_denied")
	invoke(t, s, request("alpha", 4, strings.Replace(body("alpha", 4), "prod-sim", "other", 1)), 403, "source_mismatch")
	invoke(t, s, request("alpha", 4, strings.ReplaceAll(body("alpha", 4), "2025", "2099")), 400, "invalid_time")
	invoke(t, s, request("alpha", 4, "{}"), 400, "unsupported_format")
	snap := view(t, s, 0)
	if len(snap.Batches) != 0 || snap.Generation != 1 || snap.Sources[0].Gap {
		t.Fatal("invalid request changed feed")
	}
}
