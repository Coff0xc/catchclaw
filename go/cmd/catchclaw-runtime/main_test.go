package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeapi"
)

func TestInitAndExerciseCommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	dir := filepath.Join(t.TempDir(), "init")
	if err := run(context.Background(), []string{"--init-demo", dir}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var initialized struct {
		Config string `json:"config"`
		State  string `json:"state"`
		Mode   string `json:"mode"`
	}
	if json.Unmarshal(stdout.Bytes(), &initialized) != nil || initialized.Mode != "synthetic" ||
		initialized.Config != filepath.Join(dir, "config.json") || initialized.State != filepath.Join(dir, "state") {
		t.Fatal("unexpected initialization response")
	}
	if _, err := os.Stat(filepath.Join(dir, "demo-credentials.json")); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"--init-demo", dir}, io.Discard, &stderr); err == nil {
		t.Fatal("initialized over an existing directory")
	}
	stdout.Reset()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := run(ctx, []string{"--exercise-demo", filepath.Join(t.TempDir(), "exercise")}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var exercised struct {
		Schema  string `json:"schema"`
		Allowed struct {
			Result struct {
				Decision string `json:"decision"`
			} `json:"result"`
		} `json:"allowed"`
		Replay struct {
			Code string `json:"code"`
		} `json:"redelivery_after_restart"`
	}
	if json.Unmarshal(stdout.Bytes(), &exercised) != nil || exercised.Schema != "catchclaw.runtime-demo-result/v1" ||
		exercised.Allowed.Result.Decision != "allow" || exercised.Replay.Code != "replayed" {
		t.Fatal("unexpected exercise result")
	}
}

func TestFieldInitializationCommand(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "field")
	registration := filepath.Join(base, "registration.json")
	now := time.Now().UTC()
	scope := ingest.Scope{Environment: "developer", Connector: "local"}
	raw, err := json.Marshal(runtimeapi.FieldRegistration{
		Schema: runtimeapi.FieldRegistrationSchema, AuthorizationRef: "fixture-approval", TenantID: "local-test", Region: "local",
		Sources: []runtimeapi.RegisteredProducer{{
			Source:    ingest.Source{ID: "local-directory", Schema: ingest.DirectorySchema, Scope: scope, AuthorityRef: "operator"},
			NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		}},
		Consumers: []runtimeapi.RegisteredConsumer{{
			ID: "local-reviewer", Scopes: []ingest.Scope{scope}, Capabilities: []string{runtimeapi.CapabilityStatus, runtimeapi.CapabilityOperations},
			NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		}},
		MaxSourceAgeSeconds: 60, MaxAuditEntries: 100, EnableFieldWorkspace: true,
		BackgroundPreflightIntervalMS: 100, BackgroundPreflightBatchLimit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(registration, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(t.Context(), []string{"--init-field", dir, "--registration", registration}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var workspace runtimeapi.ProvisionedWorkspace
	if json.Unmarshal(out.Bytes(), &workspace) != nil || workspace.Mode != "field" ||
		workspace.Config != filepath.Join(dir, "config.json") || workspace.State != filepath.Join(dir, "state") {
		t.Fatal("invalid field initialization paths")
	}
	cfg, err := runtimeapi.ReadConfig(workspace.Config)
	if err != nil || !cfg.EnableFieldWorkspace || cfg.BackgroundPreflightIntervalMS != 100 || cfg.BackgroundPreflightBatchLimit != 2 {
		t.Fatal("field runtime configuration was not provisioned")
	}
	for _, path := range []string{filepath.Join(workspace.State, "runtime-events.db"), filepath.Join(workspace.State, "runtime-control.db"), workspace.CredentialsIndex} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoopbackServeAndShutdown(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "demo")
	if err := run(context.Background(), []string{"--init-demo", dir}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reader, writer := io.Pipe()
	defer reader.Close()
	done := make(chan error, 1)
	go func() {
		err := run(ctx, []string{"--config", filepath.Join(dir, "config.json"), "--state", filepath.Join(dir, "state"), "--listen", "127.0.0.1:0"}, writer, io.Discard)
		_ = writer.Close()
		done <- err
	}()
	scanner := bufio.NewScanner(reader)
	if !scanner.Scan() {
		t.Fatalf("runtime failed to start: %v", scanner.Err())
	}
	addr, ok := strings.CutPrefix(scanner.Text(), "CatchClaw runtime: ")
	if !ok || !strings.HasPrefix(addr, "http://127.0.0.1:") || !strings.HasSuffix(addr, "/healthz") {
		t.Fatal("unexpected runtime listener")
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	response, err := client.Get(addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatal("runtime health check failed")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSeededRuntimeDeskCommand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new desk")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	reader, writer := io.Pipe()
	defer reader.Close()
	done := make(chan error, 1)
	go func() {
		err := run(ctx, []string{"--serve-demo", dir}, writer, io.Discard)
		_ = writer.Close()
		done <- err
	}()
	scanner := bufio.NewScanner(reader)
	if !scanner.Scan() {
		t.Fatal("seeded runtime did not start")
	}
	health, ok := strings.CutPrefix(scanner.Text(), "CatchClaw runtime: ")
	if !ok || !strings.HasPrefix(health, "http://127.0.0.1:") || !strings.HasSuffix(health, "/healthz") {
		t.Fatal("unexpected seeded runtime listener")
	}
	base := strings.TrimSuffix(health, "/healthz")
	for _, expected := range []string{"Runtime desk / 实时工作台: " + base + "/runtime/", "Consumer / 消费者: reviewer-demo, generation / 代次: 1", "Private credential file / 私有凭据: " + filepath.Join(dir, "demo-credentials.json")} {
		if !scanner.Scan() || scanner.Text() != expected {
			t.Fatal("seeded desk did not print private onboarding instructions")
		}
	}
	secretBytes, err := os.ReadFile(filepath.Join(dir, "demo-credentials.json"))
	var secrets runtimeapi.DemoSecrets
	if err != nil || json.Unmarshal(secretBytes, &secrets) != nil {
		t.Fatal("seeded synthetic credential file missing")
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+runtimeapi.StatusPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+secrets.Consumers["reviewer-demo"])
	req.Header.Set(runtimeapi.ConsumerHeader, "reviewer-demo")
	req.Header.Set(runtimeapi.ConsumerGenerationHeader, "1")
	response, err := client.Do(req)
	if err != nil {
		t.Fatal("seeded status unavailable")
	}
	var status struct {
		Sources []struct {
			LastSequence int `json:"last_sequence"`
		} `json:"sources"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&status)
	_ = response.Body.Close()
	if decodeErr != nil || response.StatusCode != http.StatusOK || len(status.Sources) != 10 {
		t.Fatal("seeded desk did not expose all authorized synthetic receipts")
	}
	for _, source := range status.Sources {
		if source.LastSequence != 1 {
			t.Fatal("seeded desk receipt was absent or duplicated")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"--serve-demo", dir}, io.Discard, io.Discard); err == nil {
		t.Fatal("seeded command accepted an existing workspace")
	}
}

func TestInvalidArguments(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--init-demo", "one", "--exercise-demo", "two"},
		{"--config", "file", "--state", "dir", "--listen", "0.0.0.0:0"},
		{"--state", "one"}, {"--init-demo", "one", "extra"},
		{"--init-field", "one"}, {"--registration", "one"},
		{"--init-field", "one", "--registration", "two", "--init-demo", "three"},
		{"--init-field", "one", "--registration", "two", "--listen", "127.0.0.1:0"},
		{"--init-field", "one", "--registration", "two", "--listen", "127.0.0.1:8080"},
		{"--serve-demo", "one", "--init-demo", "two"},
		{"--serve-demo", "one", "--config", "foo", "--state", "bar"},
		{"--serve-demo", "one", "--listen", "0.0.0.0:0"},
	} {
		if err := run(context.Background(), args, io.Discard, io.Discard); err == nil {
			t.Fatal("accepted invalid runtime arguments", args)
		}
	}
}
