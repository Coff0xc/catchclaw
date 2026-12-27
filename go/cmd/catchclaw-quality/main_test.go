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

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/detectionquality"
)

func TestCLIReportAndGateExit(t *testing.T) {
	var output bytes.Buffer
	if err := run(nil, &output, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report detectionquality.Report
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || !report.Passed || report.DataClass != "synthetic" {
		t.Fatal("default quality report failed", err)
	}
	defaultReport := bytes.Clone(output.Bytes())
	corpus, labels := detectionquality.BuiltInCorpus()
	root := t.TempDir()
	corpusPath, labelsPath := filepath.Join(root, "corpus.json"), filepath.Join(root, "labels.json")
	for path, content := range map[string][]byte{corpusPath: corpus, labelsPath: labels} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	output.Reset()
	if err := run([]string{"--corpus", corpusPath, "--labels", labelsPath}, &output, io.Discard); err != nil ||
		!bytes.Equal(defaultReport, output.Bytes()) {
		t.Fatal("supplied corpus report differs from embedded data", err)
	}
	output.Reset()
	err := run([]string{"--min-source-coverage", "0.61"}, &output, io.Discard)
	if !errors.Is(err, errGateFailed) || json.Unmarshal(output.Bytes(), &report) != nil || report.Passed {
		t.Fatal("candidate gate failure did not return the JSON and failure status", err)
	}
}

func TestCLIInvalidInputAndHelp(t *testing.T) {
	var help bytes.Buffer
	if err := run([]string{"--help"}, io.Discard, &help); !errors.Is(err, flag.ErrHelp) ||
		!strings.Contains(help.String(), "min-source-coverage") || !strings.Contains(help.String(), "labels") {
		t.Fatal("help missing", err)
	}
	for _, args := range [][]string{
		{"--corpus", "test.json"}, {"--labels", "test.json"},
		{"--corpus", "https://example.invalid/corpus", "--labels", "test.json"},
		{"--corpus", `\\example.invalid\corpus`, "--labels", "test.json"},
		{"--unknown"}, {"unexpected"},
		{"--min-precision", "NaN"}, {"--max-known-abstentions", "-1"},
	} {
		var output bytes.Buffer
		if err := run(args, &output, io.Discard); err == nil || output.Len() != 0 {
			t.Fatalf("invalid input accepted: %v", args)
		}
	}
}
