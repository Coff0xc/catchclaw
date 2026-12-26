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

func TestInvalidArguments(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--init-demo", "one", "--exercise-demo", "two"},
		{"--config", "file", "--state", "dir", "--listen", "0.0.0.0:0"},
		{"--state", "one"}, {"--init-demo", "one", "extra"},
	} {
		if err := run(context.Background(), args, io.Discard, io.Discard); err == nil {
			t.Fatal("accepted invalid runtime arguments", args)
		}
	}
}
