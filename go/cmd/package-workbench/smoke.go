package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Exercise the actual ZIP member with its built-in in-memory defaults.
// Never invoke a browser in CI. Only the freshly started child's numeric
// loopback port is usable. Redirects and environment proxies are disabled.
func smokeTest(binary string) error {
	return smokeTestAt(binary, "internal/enterprise/workbench/sample", "")
}

func smokeTestAt(binary, reports, directory string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	check := exec.CommandContext(ctx, binary, "--reports", reports, "--check")
	check.Dir = directory
	summary, err := check.CombinedOutput()
	if err != nil || !json.Valid(summary) {
		return fmt.Errorf("packaged report check failed: %s", summary)
	}
	helpCommand := exec.CommandContext(ctx, binary, "--help")
	helpCommand.Dir = directory
	help, _ := helpCommand.CombinedOutput()
	if !bytes.Contains(help, []byte("-open")) {
		return fmt.Errorf("workbench does not advertise --open")
	}
	child := exec.CommandContext(ctx, binary)
	child.Dir = directory
	stream, err := child.StdoutPipe()
	if err != nil {
		return err
	}
	if err := child.Start(); err != nil {
		return err
	}
	defer func() { cancel(); _ = child.Wait() }()
	line, err := bufio.NewReader(stream).ReadString('\n')
	if err != nil {
		return fmt.Errorf("packaged workbench failed to print its listener: %w", err)
	}
	home, err := localAddress(line)
	if err != nil {
		return err
	}
	client := http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, home, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") || !bytes.Contains(data, []byte("CatchClaw")) {
		return fmt.Errorf("packaged home page check failed")
	}
	return nil
}

func localAddress(line string) (string, error) {
	suffix, ok := strings.CutPrefix(strings.TrimSpace(line), "CatchClaw workbench: http://127.0.0.1:")
	port, slash := strings.CutSuffix(suffix, "/")
	n, err := strconv.ParseUint(port, 10, 16)
	if !ok || !slash || err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return "", fmt.Errorf("expected a loopback workbench address")
	}
	return "http://127.0.0.1:" + port + "/", nil
}
