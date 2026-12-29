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
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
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

func newFieldBrowserFixture(t *testing.T, maxSourceAgeSeconds int) *browserFixture {
	t.Helper()
	now := time.Now().UTC()
	scope := ingest.Scope{Environment: "development", Connector: "owned-inventory"}
	source := ingest.Source{ID: "directory", Schema: ingest.AssetInventorySchema, Scope: scope, AuthorityRef: "synthetic-source-approval"}
	modelScope := ingest.Scope{Environment: "development", Connector: "owned-models"}
	modelSource := ingest.Source{ID: "model-directory", Schema: ingest.AssetInventorySchema, Scope: modelScope, AuthorityRef: "synthetic-model-source-approval"}
	reg := runtimeapi.FieldRegistration{
		Schema: runtimeapi.FieldRegistrationSchema, AuthorizationRef: "synthetic-operator-approval", TenantID: "field-browser-test", Region: "local-test",
		Sources: []runtimeapi.RegisteredProducer{{Source: source, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)},
			{Source: modelSource, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}},
		Consumers: []runtimeapi.RegisteredConsumer{{ID: "asset-reviewer", Scopes: []ingest.Scope{scope, modelScope}, Capabilities: []string{runtimeapi.CapabilityStatus, runtimeapi.CapabilityAssets}, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}},
		AssetRelations: []assetgraph.RelationMapping{{Schema: assetgraph.RelationMappingSchema, RelationID: "registered-model-edge", Revision: 1, Kind: assetgraph.UsesModel,
			From: assetgraph.RelationEndpoint{SourceID: source.ID, Scope: scope, NativeID: "owned-agent"}, To: assetgraph.RelationEndpoint{SourceID: modelSource.ID, Scope: modelScope, NativeID: "owned-model"},
			ProofRef: "approved-model-relation", ValidFrom: now.Add(-time.Minute), ValidUntil: now.Add(time.Hour), KnownAt: now.Add(-time.Minute)}},
		MaxSourceAgeSeconds: maxSourceAgeSeconds, MaxAuditEntries: 100, EnableFieldWorkspace: true, BackgroundAssetIntervalMS: 100,
	}
	root := t.TempDir()
	regPath := filepath.Join(root, "registration.json")
	data, err := json.Marshal(reg)
	if err != nil || os.WriteFile(regPath, data, 0o600) != nil {
		t.Fatal("could not prepare synthetic field registration")
	}
	workspaceDir := filepath.Join(root, "field")
	workspace, err := runtimeapi.ProvisionField(workspaceDir, regPath, now)
	if err != nil {
		t.Fatal(err)
	}
	// Read only the individual, locally generated credentials identified by
	// the actual provisioner. Keep the producer credential out of the browser.
	index, err := os.ReadFile(workspace.CredentialsIndex)
	var credentials struct {
		Credentials []struct{ ID, Role, Path string } `json:"credentials"`
	}
	if err != nil || json.Unmarshal(index, &credentials) != nil || len(credentials.Credentials) != 3 {
		t.Fatal("unexpected provisioned credential index")
	}
	secrets := runtimeapi.DemoSecrets{Sources: map[string]string{}, Consumers: map[string]string{}}
	for _, credential := range credentials.Credentials {
		token, err := os.ReadFile(filepath.Join(workspaceDir, filepath.FromSlash(credential.Path)))
		if err != nil {
			t.Fatal("provisioned credential unavailable")
		}
		switch credential.Role {
		case "sources":
			secrets.Sources[credential.ID] = strings.TrimSpace(string(token))
		case "consumers":
			secrets.Consumers[credential.ID] = strings.TrimSpace(string(token))
		default:
			t.Fatal("unexpected credential role")
		}
	}
	data, err = json.Marshal(map[string]any{
		"schema": source.Schema, "tenant_id": reg.TenantID, "region": reg.Region, "source_id": source.ID, "scope": scope, "data_class": "field",
		"batch_id": "field-batch-1", "source_revision": "inventory-1", "mode": "full", "page": ingest.Page{Number: 1, Total: 1}, "started_at": now.Add(-time.Second), "ended_at": now,
		"records": []map[string]any{
			{"event_id": "agent-1", "observed_at": now, "native_id": "owned-agent", "kind": "agent", "classification": "ai", "lifecycle": "active"},
			{"event_id": "app-1", "observed_at": now, "native_id": "owned-accounting", "kind": "non_ai_application", "classification": "non_ai", "lifecycle": "active"},
			{"event_id": "host-1", "observed_at": now, "native_id": "owned-host", "kind": "host", "classification": "unknown", "lifecycle": "unknown"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	modelData, err := json.Marshal(map[string]any{
		"schema": modelSource.Schema, "tenant_id": reg.TenantID, "region": reg.Region, "source_id": modelSource.ID, "scope": modelScope, "data_class": "field",
		"batch_id": "model-batch-1", "source_revision": "model-1", "mode": "full", "page": ingest.Page{Number: 1, Total: 1}, "started_at": now.Add(-time.Second), "ended_at": now,
		"records": []map[string]any{{"event_id": "model-1", "observed_at": now, "native_id": "owned-model", "kind": "model", "classification": "ai", "lifecycle": "active"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	config, err := runtimeapi.ReadConfig(workspace.Config)
	if err != nil {
		t.Fatal(err)
	}
	service, err := runtimeapi.Open(workspace.State, workspace.Config)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &browserFixture{config: workspace.Config, demo: runtimeapi.Demo{Config: config, Secrets: secrets, Exports: []runtimeapi.DemoExport{{SourceID: source.ID, Data: data}, {SourceID: modelSource.ID, Data: modelData}}}, server: httptest.NewServer(service)}
	t.Cleanup(func() {
		fixture.server.Close()
		if err := service.Close(); err != nil {
			t.Error(err)
		}
	})
	return fixture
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
	case "revoke-model", "revoke-directory":
		sourceID := "model-directory"
		if cmd == "revoke-directory" {
			sourceID = "directory"
		}
		f.demo.Config.Revision++
		for i, grant := range f.demo.Config.Feed.Grants {
			if grant.SourceID == sourceID {
				f.demo.Config.Feed.Grants[i].Generation++
				f.demo.Config.Feed.Grants[i].Revoked = true
				f.save(t)
				return
			}
		}
		t.Fatal("no registered inventory source")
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
	t.Run("synthetic", func(t *testing.T) { runBrowserJourney(t, newBrowserFixture(t), "synthetic", 10) })
	t.Run("field_assets", func(t *testing.T) { runBrowserJourney(t, newFieldBrowserFixture(t, 300), "field_assets", 6) })
	t.Run("field_asset_freshness", func(t *testing.T) {
		runBrowserJourney(t, newFieldBrowserFixture(t, 15), "field_asset_freshness", 5)
	})
}

func runBrowserJourney(t *testing.T, f *browserFixture, mode string, checkpoints int) {
	t.Helper()
	if runBrowserAttempt(t, f, mode, checkpoints) {
		t.Log("isolated Chromium did not reach DevTools; retrying once with a new private browser profile")
		if runBrowserAttempt(t, f, mode, checkpoints) {
			t.Fatal("isolated Chromium did not reach DevTools on either startup attempt")
		}
	}
}

// A startup-only failure may occur on a loaded CI runner before the browser
// has opened a test tab or the fixture has accepted any producer request.
// Every started journey, and every failure after reaching DevTools, retains
// the ordinary checkpoint assertions and is never retried.
func runBrowserAttempt(t *testing.T, f *browserFixture, mode string, checkpoints int) bool {
	t.Helper()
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
		"origin": f.server.URL, "tokens": f.demo.Secrets.Consumers, "profile": t.TempDir(), "mode": mode,
	}); err != nil {
		t.Fatal("could not initialize the private browser exercise")
	}
	scanner := bufio.NewScanner(out)
	stage := 0
	for scanner.Scan() {
		line := scanner.Text()
		switch line {
		case "seed", "gap", "revoke", "revoke-model", "revoke-directory":
			f.step(t, line)
			if err := encoder.Encode(true); err != nil {
				t.Fatal("could not signal browser exercise")
			}
		case "ready", "missing", "review", "conflict", "effects", "receipts", "disconnected", "limited", "revoked", "fresh", "source-stale", "stale", "history-loaded", "history-localized", "history-inflight", "done":
			t.Logf("browser checkpoint %d (%s)", stage, line)
			stage++
		default:
			t.Fatal("unknown browser checkpoint")
		}
	}
	err = cmd.Wait()
	waited = true
	if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 250 && stage == 0 && scanner.Err() == nil {
		return true
	}
	if scanner.Err() != nil || err != nil || stage != checkpoints {
		t.Fatalf("browser journey stopped after %d checkpoints (%v)", stage, err)
	}
	return false
}
