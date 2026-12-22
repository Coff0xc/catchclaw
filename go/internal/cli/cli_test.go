package cli

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/baseline"
	"github.com/Coff0xc/catchclaw/go/internal/core"
	"github.com/Coff0xc/catchclaw/go/internal/oob"
)

func TestAcceptFlagsAfterPositionalArgumentsAreParsed(t *testing.T) {
	set := flag.NewFlagSet("accept sign", flag.ContinueOnError)
	key := set.String("key", "", "signing key")
	jsonOutput := set.Bool("json", false, "json output")
	args := flagsFirst([]string{"profile.json", "--key", "private.pem", "--json"}, set)
	if err := set.Parse(args); err != nil {
		t.Fatal(err)
	}
	if *key != "private.pem" || !*jsonOutput || set.NArg() != 1 || set.Arg(0) != "profile.json" {
		t.Fatalf("flags after positional argument were not parsed: key=%q json=%v args=%v", *key, *jsonOutput, set.Args())
	}
}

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
	for _, format := range []string{"json", "html", "markdown", "sarif"} {
		path := filepath.Join(dir, "report."+format)
		if err := writeReports(results, path, format); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if format == "sarif" {
			if !strings.Contains(text, `"version": "2.1.0"`) || !strings.Contains(text, `"name": "CatchClaw"`) {
				t.Fatalf("invalid sarif report: %s", text)
			}
			continue
		}
		if !strings.Contains(text, "127.0.0.1") || !strings.Contains(text, "127.0.0.2") {
			t.Fatalf("%s report is missing targets: %s", format, text)
		}
	}
}

func TestNormalizeReportFormat(t *testing.T) {
	if got, ok := normalizeReportFormat("MD"); !ok || got != "markdown" {
		t.Fatalf("MD -> %q, %v", got, ok)
	}
	if got, ok := normalizeReportFormat("SARIF"); !ok || got != "sarif" {
		t.Fatalf("SARIF -> %q, %v", got, ok)
	}
	if _, ok := normalizeReportFormat("xml"); ok {
		t.Fatal("unsupported format accepted")
	}
}

func TestParseFailOnValidation(t *testing.T) {
	spec, err := parseFailOn("high,confirmed,new,escalated,any")
	if err != nil {
		t.Fatal(err)
	}
	if !spec.any || !spec.confirmed || !spec.newOnly || !spec.escalated || len(spec.thresholds) != 1 || spec.thresholds[0] != core.High {
		t.Fatalf("spec = %#v", spec)
	}
	if _, err := parseFailOn("high,not-a-token"); err == nil {
		t.Fatal("invalid fail-on token accepted")
	}
}

func TestEvaluateFailOnThresholdsAndBaseline(t *testing.T) {
	low := core.NewFinding("10.0.0.1:8080", "info_mod", "Info", core.Low, "desc")
	result := core.NewScanResult(core.Target{Host: "10.0.0.1", Port: 8080})
	result.Findings = append(result.Findings, low)
	results := []*core.ScanResult{result}

	highSpec, _ := parseFailOn("high")
	if triggered, _ := evaluateFailOn(highSpec, results, nil); triggered {
		t.Fatal("low finding must not trigger high gate")
	}
	anySpec, _ := parseFailOn("any")
	if triggered, _ := evaluateFailOn(anySpec, results, nil); !triggered {
		t.Fatal("any must trigger on a finding")
	}
	confirmedSpec, _ := parseFailOn("confirmed")
	if triggered, _ := evaluateFailOn(confirmedSpec, results, nil); triggered {
		t.Fatal("signal must not trigger confirmed gate")
	}
	result.Findings[0] = low.WithConfirmed()
	if triggered, _ := evaluateFailOn(confirmedSpec, results, nil); !triggered {
		t.Fatal("confirmed finding must trigger confirmed gate")
	}

	previous := baseline.Update(nil, []*core.ScanResult{core.NewScanResult(core.Target{Host: "10.0.0.1", Port: 8080})})
	diff := baseline.Compare(previous, results)
	newSpec, _ := parseFailOn("new")
	if triggered, _ := evaluateFailOn(newSpec, results, diff); !triggered {
		t.Fatal("new finding must trigger new gate")
	}
	cleanDiff := baseline.Compare(baseline.Update(nil, results), results)
	if triggered, _ := evaluateFailOn(newSpec, results, cleanDiff); triggered {
		t.Fatal("unchanged finding must not trigger new gate")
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
