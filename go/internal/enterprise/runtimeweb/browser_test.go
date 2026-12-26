package runtimeweb_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeapi"
)

type browserFixture struct {
	demo   runtimeapi.Demo
	config string
	server *httptest.Server
}

func newBrowserFixture(t *testing.T) *browserFixture {
	t.Helper()
	demo, err := runtimeapi.NewDemo(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f := &browserFixture{demo: demo, config: filepath.Join(t.TempDir(), "config.json")}
	f.save(t)
	service, err := runtimeapi.Open(t.TempDir(), f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewServer(service)
	t.Cleanup(func() {
		f.server.Close()
		if err := service.Close(); err != nil {
			t.Error(err)
		}
	})
	return f
}

func (f *browserFixture) save(t *testing.T) {
	t.Helper()
	data, err := json.Marshal(f.demo.Config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.config, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The browser never receives a producer credential. Only this test fixture
// publishes the native synthetic exports through the real receiver.
func (f *browserFixture) push(t *testing.T, batch runtimeapi.DemoExport, seq string, expected int) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.server.URL+livefeed.PushPath, bytes.NewReader(batch.Data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.demo.Secrets.Sources[batch.SourceID])
	req.Header.Set(livefeed.SourceHeader, batch.SourceID)
	req.Header.Set(livefeed.GenerationHeader, "1")
	req.Header.Set(livefeed.SequenceHeader, seq)
	client := f.server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		t.Fatal("producer request failed")
	}
	defer func() { _ = res.Body.Close() }()
	var receipt livefeed.Receipt
	if json.NewDecoder(io.LimitReader(res.Body, 16384)).Decode(&receipt) != nil || res.StatusCode != expected ||
		(seq == "1" && receipt.Code != "accepted") || (seq == "3" && receipt.Code != "sequence_gap") {
		t.Fatalf("unexpected synthetic receipt for sequence %s, HTTP %d", seq, res.StatusCode)
	}
}

func (f *browserFixture) step(t *testing.T, cmd string) {
	t.Helper()
	switch cmd {
	case "seed":
		for _, batch := range f.demo.Exports {
			f.push(t, batch, "1", http.StatusCreated)
		}
	case "gap":
		// A fresh ID is required. Redelivery of the original ID with another
		// sequence would be a batch conflict rather than a missing receipt.
		batch := f.demo.Exports[0]
		batch.Data = bytes.Replace(batch.Data, []byte("-batch-1"), []byte("-batch-3"), 1)
		f.push(t, batch, "3", http.StatusConflict)
	case "revoke":
		f.demo.Config.Revision++
		for i, grant := range f.demo.Config.Consumers {
			if grant.ID == "crm-reader" {
				f.demo.Config.Consumers[i].Generation++
				f.demo.Config.Consumers[i].Revoked = true
				f.save(t)
				return
			}
		}
		t.Fatal("no restricted demo consumer")
	default:
		t.Fatal("unrecognized browser fixture step")
	}
}

// TestRuntimeBrowser is opt-in. Its temp state, synthetic config and browser
// profile disappear at exit. Tokens travel only through an anonymous pipe.
func TestRuntimeBrowser(t *testing.T) {
	if os.Getenv("CATCHCLAW_RUNTIME_BROWSER") != "1" {
		t.Skip("set CATCHCLAW_RUNTIME_BROWSER=1 for a local Chromium exercise")
	}
	browser := os.Getenv("CATCHCLAW_RUNTIME_CHROME")
	if !filepath.IsAbs(browser) {
		t.Fatal("set CATCHCLAW_RUNTIME_CHROME to an installed Chrome or Chromium executable")
	}
	f := newBrowserFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "testdata/browser.mjs")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	// No page responses, DevTools payloads, or consumer values are logged.
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		_ = in.Close()
		if !waited {
			_ = cmd.Wait()
		}
	}()
	encoder := json.NewEncoder(in)
	if err := encoder.Encode(map[string]any{
		"origin": f.server.URL, "tokens": f.demo.Secrets.Consumers, "profile": t.TempDir(),
	}); err != nil {
		t.Fatal("could not initialize the private browser exercise")
	}
	scanner := bufio.NewScanner(out)
	stage := 0
	for scanner.Scan() {
		line := scanner.Text()
		switch line {
		case "seed", "gap", "revoke":
			f.step(t, line)
			if err := encoder.Encode(true); err != nil {
				t.Fatal("could not signal browser exercise")
			}
		case "ready", "missing", "review", "conflict", "effects", "receipts", "disconnected", "limited", "revoked", "done":
			t.Logf("browser checkpoint %d (%s)", stage, line)
			stage++
		default:
			t.Fatal("unknown browser checkpoint")
		}
	}
	err = cmd.Wait()
	waited = true
	if scanner.Err() != nil || err != nil || stage != 10 {
		t.Fatalf("browser journey stopped after %d checkpoints (%v)", stage, err)
	}
}
