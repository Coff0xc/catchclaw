package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/internal/core"
)

func TestBuildSARIFLevelsRulesAndFingerprints(t *testing.T) {
	first := core.NewScanResult(core.Target{Host: "10.0.0.1", Port: 8080})
	critical := core.NewFinding("10.0.0.1:8080", "rce", "Remote code execution", core.Critical, "desc")
	critical = critical.WithEvidence("proof").WithConfirmed()
	first.Findings = append(first.Findings, critical)

	second := core.NewScanResult(core.Target{Host: "10.0.0.2", Port: 8080})
	medium := core.NewFinding("10.0.0.2:8080", "rce", "Remote code execution", core.Medium, "desc")
	low := core.NewFinding("10.0.0.2:8080", "headers", "Missing header", core.Low, "desc")
	second.Findings = append(second.Findings, medium, low)

	document := BuildSARIF([]*core.ScanResult{first, second})
	if document.Version != "2.1.0" || document.Schema == "" {
		t.Fatalf("document header = %#v", document)
	}
	if len(document.Runs) != 1 {
		t.Fatalf("runs = %d", len(document.Runs))
	}
	driver := document.Runs[0].Tool.Driver
	if driver.Name != "CatchClaw" || driver.Version != buildinfo.Version {
		t.Fatalf("driver = %#v", driver)
	}
	if len(driver.Rules) != 2 {
		t.Fatalf("rules must be deduped by module: %#v", driver.Rules)
	}
	if driver.Rules[0].ID != "headers" || driver.Rules[1].ID != "rce" {
		t.Fatalf("rules not sorted: %#v", driver.Rules)
	}
	results := document.Runs[0].Results
	if len(results) != 3 {
		t.Fatalf("results = %d", len(results))
	}
	levels := map[string]string{}
	for _, result := range results {
		levels[result.Properties["target"].(string)+"/"+result.Properties["severity"].(string)] = result.Level
		if result.PartialFingerprints["catchclaw/v1"] == "" {
			t.Fatalf("missing fingerprint: %#v", result)
		}
		if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation.ArtifactLocation.URI == "" {
			t.Fatalf("missing location: %#v", result)
		}
	}
	if levels["10.0.0.1:8080/critical"] != "error" {
		t.Fatalf("critical level = %q", levels["10.0.0.1:8080/critical"])
	}
	if levels["10.0.0.2:8080/medium"] != "warning" {
		t.Fatalf("medium level = %q", levels["10.0.0.2:8080/medium"])
	}
	if levels["10.0.0.2:8080/low"] != "note" {
		t.Fatalf("low level = %q", levels["10.0.0.2:8080/low"])
	}
}

func TestWriteSARIFAndBaselineJSON(t *testing.T) {
	result := core.NewScanResult(core.Target{Host: "127.0.0.1", Port: 8080})
	result.Findings = append(result.Findings, core.NewFinding("127.0.0.1:8080", "rce", "RCE", core.High, "desc"))
	result.Baseline = &core.BaselineDelta{BaselineFile: "baseline.json", New: 1, Unchanged: 0}
	dir := t.TempDir()

	sarifPath := filepath.Join(dir, "report.sarif")
	if err := WriteSARIF([]*core.ScanResult{result}, sarifPath); err != nil {
		t.Fatal(err)
	}
	var parsed SARIFReport
	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed.Version != "2.1.0" || len(parsed.Runs) != 1 || len(parsed.Runs[0].Results) != 1 {
		t.Fatalf("parsed = %#v", parsed)
	}

	jsonPath := filepath.Join(dir, "report.json")
	if err := WriteJSON(result, jsonPath); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Baseline *core.BaselineDelta `json:"baseline"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Baseline == nil || payload.Baseline.New != 1 || payload.Baseline.BaselineFile != "baseline.json" {
		t.Fatalf("baseline missing from JSON report: %s", data)
	}
}
