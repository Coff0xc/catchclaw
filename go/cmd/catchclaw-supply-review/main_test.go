package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

func sampleClock() time.Time {
	return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
}

func TestSampleAndExplicitLocalFileEntry(t *testing.T) {
	var result bytes.Buffer
	if err := run([]string{"--demo"}, &result, io.Discard, sampleClock); err != nil {
		t.Fatal(err)
	}
	var report supply.PatchReviewReport
	if err := json.Unmarshal(result.Bytes(), &report); err != nil || report.Schema != supply.PatchReportSchema || len(report.Checkpoints) != 6 {
		t.Fatal("unexpected report", err)
	}
	root := t.TempDir()
	registration, evidence := supply.PatchReviewSample()
	regPath, dataPath := filepath.Join(root, "registration.json"), filepath.Join(root, "evidence.json")
	for path, body := range map[string][]byte{regPath: registration, dataPath: evidence} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var external bytes.Buffer
	if err := run([]string{"--registration", regPath, "--evidence", dataPath}, &external, io.Discard, sampleClock); err != nil ||
		!bytes.Equal(result.Bytes(), external.Bytes()) {
		t.Fatal("explicit files did not reproduce the demo report", err)
	}
}

func TestInvalidInputAndHelp(t *testing.T) {
	var help bytes.Buffer
	if err := run([]string{"--help"}, io.Discard, &help, sampleClock); !errors.Is(err, flag.ErrHelp) ||
		!strings.Contains(help.String(), "registration") || !strings.Contains(help.String(), "evidence") {
		t.Fatal("missing CLI help", err)
	}
	for _, args := range [][]string{
		nil, {"--demo", "--registration", "x"}, {"--registration", "x"},
		{"--registration", "https://example.invalid/registration", "--evidence", "data.json"},
		{"--registration", `\\example.invalid\registration`, "--evidence", "data.json"},
		{"--demo", "extra"}, {"--unrecognized"},
	} {
		var result bytes.Buffer
		if err := run(args, &result, io.Discard, sampleClock); err == nil || result.Len() != 0 {
			t.Fatalf("invalid input accepted: %v", args)
		}
	}
	var expired bytes.Buffer
	if err := run([]string{"--demo"}, &expired, io.Discard, func() time.Time {
		return time.Date(2032, 1, 1, 0, 0, 0, 0, time.UTC)
	}); err == nil || expired.Len() != 0 {
		t.Fatal("expired sample authorization produced evidence")
	}
	invalidRegistration := filepath.Join(t.TempDir(), "unapproved.json")
	if err := os.WriteFile(invalidRegistration, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"--registration", invalidRegistration, "--evidence", "nonexistent-evidence.json"}, io.Discard, io.Discard, sampleClock)
	if err == nil || !strings.Contains(err.Error(), "registration required") {
		t.Fatal("evidence read preceded the authorization check", err)
	}
}
