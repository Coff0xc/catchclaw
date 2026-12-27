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

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

func demoClock() time.Time {
	return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
}

func TestDemoAndExplicitEvidenceReport(t *testing.T) {
	var embedded bytes.Buffer
	if err := run([]string{"--demo"}, &embedded, io.Discard, demoClock); err != nil {
		t.Fatal(err)
	}
	var report perimeter.PostureReviewReport
	if err := json.Unmarshal(embedded.Bytes(), &report); err != nil || report.Schema != perimeter.PostureReportSchema ||
		len(report.Checkpoints) != 6 || len(report.Checkpoints[0].Findings) != 9 {
		t.Fatal("unexpected posture report", err)
	}
	root := t.TempDir()
	registration, data := perimeter.PostureReviewSample()
	regPath, dataPath := filepath.Join(root, "registration.json"), filepath.Join(root, "evidence.json")
	for path, body := range map[string][]byte{regPath: registration, dataPath: data} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var external bytes.Buffer
	if err := run([]string{"--registration", regPath, "--evidence", dataPath}, &external, io.Discard, demoClock); err != nil ||
		!bytes.Equal(embedded.Bytes(), external.Bytes()) {
		t.Fatal("local evidence report did not reproduce the embedded benchmark", err)
	}
}

func TestPerimeterCLIHelpAndLocalAuthorization(t *testing.T) {
	var help bytes.Buffer
	if err := run([]string{"--help"}, io.Discard, &help, demoClock); !errors.Is(err, flag.ErrHelp) ||
		!strings.Contains(help.String(), "registration") || !strings.Contains(help.String(), "evidence") {
		t.Fatal("missing command help", err)
	}
	for _, args := range [][]string{
		nil, {"--demo", "--evidence", "x"}, {"--registration", "x"}, {"--demo", "extra"},
		{"--registration", "https://example.invalid/registration", "--evidence", "data.json"},
		{"--registration", `\\example.invalid\registration`, "--evidence", "data.json"},
		{"--unrecognized"},
	} {
		var output bytes.Buffer
		if err := run(args, &output, io.Discard, demoClock); err == nil || output.Len() != 0 {
			t.Fatalf("invalid command accepted: %v", args)
		}
	}
	root := t.TempDir()
	registration := filepath.Join(root, "unapproved.json")
	if err := os.WriteFile(registration, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"--registration", registration, "--evidence", "nonexistent-evidence.json"}, io.Discard, io.Discard, demoClock)
	if err == nil || !strings.Contains(err.Error(), "registration required") {
		t.Fatal("evidence was opened before operator approval validation", err)
	}
}
