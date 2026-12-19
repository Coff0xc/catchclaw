package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/core"
	"github.com/Coff0xc/catchclaw/go/internal/oob"
)

func TestSeveritySetValidation(t *testing.T) {
	allowed, err := severitySet("critical,high")
	if err != nil || !allowed[core.Critical] || !allowed[core.High] || allowed[core.Medium] {
		t.Fatalf("severity set = %#v, err=%v", allowed, err)
	}
	if _, err := severitySet("critical,nope"); err == nil {
		t.Fatal("invalid severity must fail")
	}
	if _, err := severitySet(""); err != nil {
		t.Fatalf("empty filter: %v", err)
	}
}

func TestWriteReportsSupportsMultiTargetFormats(t *testing.T) {
	results := []*core.ScanResult{
		core.NewScanResult(core.Target{Host: "127.0.0.1", Port: 8001}),
		core.NewScanResult(core.Target{Host: "127.0.0.2", Port: 8002}),
	}
	dir := t.TempDir()
	for _, format := range []string{"json", "html", "markdown"} {
		path := filepath.Join(dir, "report."+format)
		if err := writeReports(results, path, format); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if !strings.Contains(text, "127.0.0.1") || !strings.Contains(text, "127.0.0.2") {
			t.Fatalf("%s report is missing targets: %s", format, text)
		}
	}
}

func TestNormalizeReportFormat(t *testing.T) {
	if got, ok := normalizeReportFormat("MD"); !ok || got != "markdown" {
		t.Fatalf("MD -> %q, %v", got, ok)
	}
	if _, ok := normalizeReportFormat("xml"); ok {
		t.Fatal("unsupported format accepted")
	}
}

func TestOOBFindingIsConfirmedAndKeepsOnlyQueryKeys(t *testing.T) {
	finding := oobFinding(core.Target{Host: "127.0.0.1", Port: 8080}, oob.Hit{
		Method:     "GET",
		Path:       "/o/token/scan",
		QueryKeys:  []string{"api_key", "probe"},
		RemoteAddr: "127.0.0.1:50000",
	})
	if finding.Confidence != core.ConfidenceConfirmed || finding.Module != "oob_callback" {
		t.Fatalf("finding = %#v", finding)
	}
	if !strings.Contains(finding.Evidence, "query_keys=api_key,probe") {
		t.Fatalf("evidence = %q", finding.Evidence)
	}
}
