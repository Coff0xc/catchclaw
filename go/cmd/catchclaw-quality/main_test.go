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
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || !report.Passed || report.DataClass != "synthetic" ||
		report.SupportClaim.GroupBasis != "source_scoped_asset_id" || len(report.SupportClaim.Groups) != 3 ||
		report.SupportClaim.IndependentHoldoutVerified || report.SupportClaim.PublicClaimEligible {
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

func TestCLIReviewMode(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"--review"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report detectionquality.ReviewReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || !report.Passed || report.Total.TP != 28 ||
		report.SupportClaim.GroupBasis != "source_scoped_asset_id" || len(report.SupportClaim.Groups) != 5 ||
		report.SupportClaim.IndependentHoldoutVerified || report.SupportClaim.PublicClaimEligible {
		t.Fatal("review report failed", err)
	}
	embedded := bytes.Clone(out.Bytes())
	corpus, labels := detectionquality.BuiltInReviewCorpus()
	root := t.TempDir()
	corpusPath, labelsPath := filepath.Join(root, "review-corpus.json"), filepath.Join(root, "review-labels.json")
	for path, content := range map[string][]byte{corpusPath: corpus, labelsPath: labels} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out.Reset()
	if err := run([]string{"--review", "--corpus", corpusPath, "--labels", labelsPath}, &out, io.Discard); err != nil ||
		!bytes.Equal(embedded, out.Bytes()) {
		t.Fatal("review files differ from embedded benchmark", err)
	}
	out.Reset()
	err := run([]string{"--review", "--min-source-coverage", "0.67"}, &out, io.Discard)
	if !errors.Is(err, errGateFailed) || json.Unmarshal(out.Bytes(), &report) != nil || report.Passed {
		t.Fatal("failed review candidate did not emit its report")
	}
}
