package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/feedsync"
)

func TestWorkloadCLIArguments(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "injected-private-value")
	if err := os.WriteFile(private, command(t, nil, "--sample", "--part", "contract"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--input", "-", "--state", t.TempDir(), "--contract", private,
		"--at", "2026-12-20T12:06:00Z", "--known-at", "2026-12-20T12:07:00Z"}
	delivery := command(t, nil, "--scenario", "interrupted", "--part", "delivery")
	for _, flags := range [][]string{
		{"--status-only", "--sample"}, {"--workload", dir, "--sample"}, {"--workload", dir, "--input", "-"},
		append(args, "--workload", "-"), append(args, "--workload", ""), append(args, "--status-only"),
		append(args, "--workload", dir, "--perimeter"), append(args, "--workload", dir, "--part", "delivery"),
		append(args, "--workload", dir, "--contract", private+"-missing"), append(args, "--workload", dir, "--state", private),
		append(args, "--workload", dir, "--input", private+"-missing"),
	} {
		var stdout, stderr bytes.Buffer
		err := run(flags, bytes.NewReader(delivery), &stdout, &stderr)
		if err == nil || stdout.Len() != 0 || strings.Contains(err.Error()+stderr.String(), "injected-private-value") {
			t.Fatal("unexpected workload option or diagnostic")
		}
	}
	var out, log bytes.Buffer
	err := run(append(args, "--workload", dir), bytes.NewReader(delivery), &out, &log)
	var event feedsync.WorkloadEvent
	if err == nil || out.Len() != 0 || json.Unmarshal(log.Bytes(), &event) != nil || event.Action != "ingress.receive" || event.Outcome != "unavailable" ||
		strings.Contains(err.Error()+log.String(), dir) {
		t.Fatal("broker outage did not return a minimal operational event")
	}
}
