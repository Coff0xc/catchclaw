package catchclaw_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw"
)

type demoModule struct{}

func (demoModule) Meta() catchclaw.ModuleMeta {
	return catchclaw.ModuleMeta{
		ID:       "sdk_demo_probe",
		Name:     "SDK Demo Probe",
		Category: catchclaw.CategoryAPI,
		Phase:    catchclaw.PhaseRecon,
	}
}

type ssrfModule struct{}

func (ssrfModule) Meta() catchclaw.ModuleMeta {
	return catchclaw.ModuleMeta{ID: "ssrf", Name: "SSRF probe", Category: catchclaw.CategorySSRF, Phase: catchclaw.PhaseExecution}
}

func (ssrfModule) Run(catchclaw.Target, catchclaw.Config) ([]catchclaw.Finding, catchclaw.Outcome) {
	return nil, catchclaw.OutcomeClean
}

func (demoModule) Run(target catchclaw.Target, cfg catchclaw.Config) ([]catchclaw.Finding, catchclaw.Outcome) {
	if target.Port < 1 || !cfg.Quiet {
		return nil, catchclaw.OutcomeError
	}
	return []catchclaw.Finding{{
		Title:       "SDK demo finding",
		Severity:    catchclaw.High,
		Description: "custom module executed",
		Confidence:  catchclaw.ConfidenceConfirmed,
	}}, catchclaw.OutcomeSuccess
}

func TestEngineRunsExplicitRegistryModule(t *testing.T) {
	registry := catchclaw.NewRegistry()
	if err := registry.Register(demoModule{}); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(demoModule{}); err == nil {
		t.Fatal("duplicate module ID accepted")
	}

	cfg := catchclaw.DefaultConfig()
	cfg.Quiet = true
	cfg.Timeout = time.Second
	engine := catchclaw.New(cfg, catchclaw.WithRegistry(registry))
	if engine.ModuleCount() != 1 {
		t.Fatalf("module count = %d", engine.ModuleCount())
	}

	result, err := engine.Scan(catchclaw.Target{Host: "127.0.0.1", Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %#v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.Module != "sdk_demo_probe" || finding.Target != "127.0.0.1:1" {
		t.Fatalf("finding attribution = %#v", finding)
	}
	if finding.Timestamp == "" || finding.Confidence != catchclaw.ConfidenceConfirmed {
		t.Fatalf("finding defaults = %#v", finding)
	}
	if result.CountConfirmed() != 1 || result.CountSignals() != 0 || result.RiskScore() != 15 {
		t.Fatalf("summary confirmed=%d signals=%d score=%d", result.CountConfirmed(), result.CountSignals(), result.RiskScore())
	}

	many, err := engine.ScanMany([]catchclaw.Target{{Host: "127.0.0.1", Port: 1}, {Host: "127.0.0.2", Port: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if len(many) != 2 || len(many[1].Findings) != 1 {
		t.Fatalf("multi-scan results = %#v", many)
	}
	if _, err := engine.ScanMany([]catchclaw.Target{{Host: "127.0.0.1", Port: 0}}); err == nil {
		t.Fatal("invalid target accepted in ScanMany")
	}
}

func TestEngineReportsMissingStaticDependency(t *testing.T) {
	registry := catchclaw.NewRegistry()
	if err := registry.Register(ssrfModule{}); err != nil {
		t.Fatal(err)
	}
	cfg := catchclaw.DefaultConfig()
	cfg.Quiet = true
	engine := catchclaw.New(cfg, catchclaw.WithRegistry(registry))

	result, err := engine.Scan(catchclaw.Target{Host: "127.0.0.1", Port: 1})
	if err == nil {
		t.Fatal("scan with an unresolved static dependency returned success")
	}
	if result == nil || len(result.Errors) != 1 || len(result.Findings) != 0 {
		t.Fatalf("incomplete scan result = %#v", result)
	}
}

func TestDefaultRegistryAndModuleMetadata(t *testing.T) {
	registry := catchclaw.DefaultRegistry()
	if registry.Count() < 400 {
		t.Fatalf("built-in module count = %d", registry.Count())
	}
	modules := registry.Modules()
	if len(modules) != registry.Count() {
		t.Fatalf("metadata count = %d, registry count = %d", len(modules), registry.Count())
	}
	if modules[0].ID > modules[len(modules)-1].ID {
		t.Fatal("module metadata is not sorted")
	}
	if !registry.Has("prompt_inject") {
		t.Fatal("built-in prompt_inject missing")
	}
}

func TestRegistryRejectsInvalidModule(t *testing.T) {
	registry := catchclaw.NewRegistry()
	invalid := invalidModule{}
	if err := registry.Register(invalid); err == nil {
		t.Fatal("invalid module ID accepted")
	}
}

type invalidModule struct{}

func (invalidModule) Meta() catchclaw.ModuleMeta {
	return catchclaw.ModuleMeta{ID: "BAD ID"}
}

func (invalidModule) Run(catchclaw.Target, catchclaw.Config) ([]catchclaw.Finding, catchclaw.Outcome) {
	return nil, catchclaw.OutcomeClean
}

func TestParseTargetAndSeverityJSON(t *testing.T) {
	target, err := catchclaw.ParseTarget("[::1]:8443", true)
	if err != nil {
		t.Fatal(err)
	}
	if target.Host != "::1" || target.Port != 8443 || !target.UseTLS || target.String() != "[::1]:8443" {
		t.Fatalf("target = %#v, string=%q", target, target.String())
	}
	if _, err := catchclaw.ParseTarget("127.0.0.0/30", false); err == nil {
		t.Fatal("multi-target CIDR accepted by ParseTarget")
	}

	data, err := json.Marshal(catchclaw.Critical)
	if err != nil || string(data) != `"critical"` {
		t.Fatalf("severity JSON = %s, err=%v", data, err)
	}
	var severity catchclaw.Severity
	if err := json.Unmarshal([]byte(`"high"`), &severity); err != nil || severity != catchclaw.High {
		t.Fatalf("severity = %v, err=%v", severity, err)
	}
}

func TestLoadConfigAppliesProfileAndDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catchclaw.yaml")
	content := `scanner:
  timeout: 7
  concurrency: 4
  tls_skip_verify: false
profile:
  focused:
    scanner:
      timeout: 3
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := catchclaw.LoadConfig(path, "focused")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Timeout != 3*time.Second || cfg.Concurrency != 4 || cfg.TLSSkipVerify {
		t.Fatalf("config = %#v", cfg)
	}
}

func TestRunStoreRoundTrip(t *testing.T) {
	store, err := catchclaw.OpenRunStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	result := &catchclaw.ScanResult{
		Target:  catchclaw.Target{Host: "127.0.0.1", Port: 8080, Token: "must-not-persist"},
		StartAt: time.Now().UTC().Format(time.RFC3339),
		Findings: []catchclaw.Finding{{
			Target:      "127.0.0.1:8080",
			Module:      "sdk_demo_probe",
			Title:       "Stored finding",
			Severity:    catchclaw.High,
			Description: "stored by SDK",
			Confidence:  catchclaw.ConfidenceConfirmed,
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
		}},
	}
	record, path, err := store.Save([]*catchclaw.ScanResult{result})
	if err != nil {
		t.Fatal(err)
	}
	if record.Summary.Findings != 1 || record.Summary.Confirmed != 1 || record.Summary.RiskScore != 15 {
		t.Fatalf("summary = %#v", record.Summary)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "must-not-persist") {
		t.Fatal("SDK target token persisted")
	}

	loaded, err := store.Load(record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Results) != 1 || len(loaded.Results[0].Findings) != 1 {
		t.Fatalf("loaded = %#v", loaded)
	}
	entries, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].ID != record.ID {
		t.Fatalf("entries = %#v", entries)
	}
	if _, _, err := store.Save([]*catchclaw.ScanResult{{Target: catchclaw.Target{Host: "127.0.0.1", Port: 0}}}); err == nil {
		t.Fatal("invalid result saved")
	}
}
