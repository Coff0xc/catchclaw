package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	version "github.com/Coff0xc/catchclaw/go/internal/buildinfo"
)

const runtimeProgram = "catchclaw-runtime"
const connectorProgram = "catchclaw-runtime-connector"
const qualityProgram = "catchclaw-quality"
const supplyReviewProgram = "catchclaw-supply-review"
const perimeterReviewProgram = "catchclaw-perimeter-review"

// This fixed registry is deliberately separate from the general CLI. It
// includes the supported local defensive tools, and never scans cmd/.
var suitePrograms = []string{program, runtimeProgram, connectorProgram, qualityProgram, supplyReviewProgram, perimeterReviewProgram}

type suiteBinary struct {
	Command string `json:"command"`
	Path    string `json:"path"`
	Size    int    `json:"bytes"`
	SHA256  string `json:"sha256"`
}

type suiteManifest struct {
	Schema    string        `json:"schema"`
	Version   string        `json:"version"`
	Target    string        `json:"target"`
	Toolchain string        `json:"go_toolchain"`
	Binaries  []suiteBinary `json:"binaries"`
}

func suiteFolder(t target) string {
	return "catchclaw-suite-" + version.Version + "-" + t.label()
}

func (t target) suiteExecutable(command string) string {
	if t.system == "windows" {
		return command + ".exe"
	}
	return command
}

func assembleSuite(t target, out string, smoke bool) ([]byte, error) {
	files, err := t.noticesFor(suitePrograms)
	if err != nil {
		return nil, err
	}
	if err := suiteExamples(files); err != nil {
		return nil, err
	}
	scratch, err := os.MkdirTemp(out, ".suite-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratch)

	manifest := suiteManifest{Schema: "catchclaw.suite-release/v1", Version: version.Version, Target: t.label()}
	for _, command := range suitePrograms {
		name := t.suiteExecutable(command)
		binary := filepath.Join(scratch, name)
		if _, err := t.goTool("build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", binary, "./cmd/"+command); err != nil {
			return nil, err
		}
		payload, err := os.ReadFile(binary)
		if err != nil {
			return nil, err
		}
		if err := t.verifyBinaryFor(payload, files, module+"/cmd/"+command); err != nil {
			return nil, err
		}
		info, err := buildinfo.Read(bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		if manifest.Toolchain != "" && manifest.Toolchain != info.GoVersion {
			return nil, fmt.Errorf("inconsistent toolchain for %s", command)
		}
		manifest.Toolchain = info.GoVersion
		manifest.Binaries = append(manifest.Binaries, suiteBinary{command, name, len(payload), fmt.Sprintf("%x", sha256.Sum256(payload))})
		files[name] = member{payload, 0o755}
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	files["manifest.json"] = member{append(data, '\n'), 0o644}
	files["README.txt"] = member{t.suiteGuide(), 0o644}
	files[t.launcher()] = member{t.script(), 0o755}
	archive, err := archiveBundle(suiteFolder(t), files)
	if err != nil {
		return nil, err
	}
	checked, err := checkArchive(archive, suiteFolder(t), files)
	if err != nil {
		return nil, err
	}
	if smoke {
		// The entries come from the generated archive and were checked against
		// the expected member names, modes and bytes. Start only local tools.
		root := filepath.Join(scratch, "extracted suite")
		if err := smokeSuite(t, root, checked); err != nil {
			return nil, err
		}
	}
	return archive, nil
}

func suiteExamples(files bundle) error {
	for _, sample := range []struct {
		source, destination string
		names               []string
	}{
		{"internal/enterprise/workbench/sample", "examples/cases", []string{
			"workspace.json", "refund-behavior.json", "ingress-discovery.json", "ingress-api-repair.json",
			"ingress-mcp-repair.json", "ingress-recurrence.json", "supply-discovery.json", "supply-model-repair.json",
			"supply-mcp-repair.json", "supply-plugin-repair.json", "supply-recurrence.json",
		}},
		{"internal/enterprise/runtimeconnector/testdata", "examples/otlp", []string{"policy.json", "registration.json", "traces.otlp.json"}},
		{"internal/enterprise/runtimeconnector/testdata/asset-catalog", "examples/asset-catalog", []string{"policy.json", "kubernetes.json", "kubernetes-registration.json", "docker.json", "docker-registration.json", "ollama-policy.json", "ollama.json", "ollama-registration.json", "mcp-policy.json", "vscode-mcp.json", "vscode-mcp-registration.json", "copilot-mcp.json", "copilot-mcp-registration.json"}},
		{"internal/enterprise/detectionquality/testdata", "examples/quality", []string{"corpus.json", "labels.json", "review-corpus.json", "review-labels.json"}},
		{"internal/enterprise/supply/testdata/patch-review", "examples/supply-review", []string{"registration.json", "evidence.json"}},
		{"internal/enterprise/perimeter/testdata/posture-review", "examples/perimeter-review", []string{"registration.json", "evidence.json"}},
	} {
		for _, name := range sample.names {
			data, err := os.ReadFile(filepath.Join(sample.source, name))
			if err != nil {
				return err
			}
			files[sample.destination+"/"+name] = member{bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), 0o644}
		}
	}
	return nil
}

func smokeSuite(t target, root string, checked bundle) error {
	if err := os.Mkdir(root, 0o700); err != nil {
		return err
	}
	workspace, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer workspace.Close()
	for name, item := range checked {
		path, err := filepath.Localize(name)
		if err != nil {
			return err
		}
		if err := workspace.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := workspace.WriteFile(path, item.data, item.mode); err != nil {
			return err
		}
	}
	if err := smokeTestAt(filepath.Join(root, t.executable()), "examples/cases", root); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := func(program string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, filepath.Join(root, t.suiteExecutable(program)), args...)
		cmd.Dir = root
		return cmd.Output()
	}
	runtimeResult, err := command(runtimeProgram, "--exercise-demo", "runtime-exercise")
	if err != nil {
		return fmt.Errorf("packaged runtime exercise failed: %w", err)
	}
	var demo struct {
		Schema  string `json:"schema"`
		Allowed struct {
			Result struct{ Decision string } `json:"result"`
		} `json:"allowed"`
		Denied struct {
			Result struct{ Decision string } `json:"result"`
		} `json:"denied"`
		Replay struct{ Code string } `json:"redelivery_after_restart"`
	}
	if json.Unmarshal(runtimeResult, &demo) != nil || demo.Schema != "catchclaw.runtime-demo-result/v1" || demo.Allowed.Result.Decision != "allow" || demo.Denied.Result.Decision != "deny" || demo.Replay.Code != "replayed" {
		return fmt.Errorf("packaged runtime exercise returned unexpected results")
	}
	if err := smokeFieldProvision(root, command); err != nil {
		return err
	}
	if err := smokeSeededDesk(ctx, t, root); err != nil {
		return err
	}
	connectorResult, err := command(connectorProgram, "--policy", "examples/otlp/policy.json", "--registration", "examples/otlp/registration.json", "--input", "examples/otlp/traces.otlp.json", "--output", "tool-call-export.json")
	if err != nil {
		return fmt.Errorf("packaged OTLP example failed: %w", err)
	}
	var stats struct {
		Calls, Duplicates, Skipped int
		Sampling                   string
	}
	export, err := os.ReadFile(filepath.Join(root, "tool-call-export.json"))
	if err != nil || !json.Valid(export) || json.Unmarshal(connectorResult, &stats) != nil || stats.Calls != 2 || stats.Duplicates != 1 || stats.Skipped != 1 || stats.Sampling != "unknown" {
		return fmt.Errorf("packaged OTLP example returned unexpected results")
	}
	for _, profile := range []struct {
		name, policy    string
		assets, unknown int
	}{{"kubernetes", "policy.json", 2, 1}, {"docker", "policy.json", 2, 1}, {"ollama", "ollama-policy.json", 3, 0},
		{"vscode-mcp", "mcp-policy.json", 3, 0}, {"copilot-mcp", "mcp-policy.json", 3, 0}} {
		name := "asset-" + profile.name + ".json"
		result, err := command(connectorProgram, "--asset-catalog", "--policy", "examples/asset-catalog/"+profile.policy,
			"--registration", "examples/asset-catalog/"+profile.name+"-registration.json", "--input", "examples/asset-catalog/"+profile.name+".json", "--output", name)
		if err != nil {
			return fmt.Errorf("packaged %s catalog exercise failed: %w", profile.name, err)
		}
		var summary struct {
			Assets      int `json:"assets"`
			UnknownKind int `json:"unknown_kind"`
		}
		var catalog struct {
			Schema  string            `json:"schema"`
			Records []json.RawMessage `json:"records"`
		}
		export, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || json.Unmarshal(result, &summary) != nil || json.Unmarshal(export, &catalog) != nil ||
			summary.Assets != profile.assets || summary.UnknownKind != profile.unknown || catalog.Schema != "catchclaw.ai-asset-inventory-export/v1" || len(catalog.Records) != profile.assets {
			return fmt.Errorf("packaged %s catalog returned unexpected results", profile.name)
		}
	}
	if err := smokeAssetInstall(ctx, t, root, command); err != nil {
		return err
	}
	if err := smokeQuality(command); err != nil {
		return err
	}
	if err := smokeSupplyReview(root, command); err != nil {
		return err
	}
	return smokePerimeterReview(root, command)
}

func smokeQuality(command func(string, ...string) ([]byte, error)) error {
	for _, check := range []struct {
		schema, prefix, failedCoverage string
		args                           []string
		truePositives, trueNegatives   int
	}{
		{"catchclaw.asset-quality-report/v1", "", "0.61", nil, 20, 40},
		{"catchclaw.asset-evidence-review-quality/v1", "review-", "0.67", []string{"--review"}, 28, 67},
	} {
		result, err := command(qualityProgram, check.args...)
		if err != nil {
			return fmt.Errorf("packaged quality exercise failed: %w", err)
		}
		var report struct {
			Schema    string `json:"schema"`
			DataClass string `json:"data_class"`
			Passed    bool   `json:"passed"`
			Total     struct {
				TP, TN, FP, FN int
			} `json:"micro_total"`
			Claim struct {
				Eligible bool `json:"public_claim_eligible"`
			} `json:"support_claim"`
			Transitions []struct {
				Stable   bool `json:"stable_finding_id"`
				Repaired bool `json:"repaired_item_absent"`
				Evidence bool `json:"distinct_observation_evidence"`
			} `json:"repair_recurrence"`
		}
		if json.Unmarshal(result, &report) != nil || report.Schema != check.schema || report.DataClass != "synthetic" ||
			!report.Passed || report.Claim.Eligible || report.Total.TP != check.truePositives ||
			report.Total.TN != check.trueNegatives || report.Total.FP != 0 || report.Total.FN != 0 {
			return fmt.Errorf("packaged quality exercise returned unexpected results")
		}
		if check.prefix == "review-" && (len(report.Transitions) != 1 || !report.Transitions[0].Stable ||
			!report.Transitions[0].Repaired || !report.Transitions[0].Evidence) {
			return fmt.Errorf("packaged review recurrence exercise failed")
		}
		externalArgs := append(append([]string{}, check.args...), "--corpus", "examples/quality/"+check.prefix+"corpus.json",
			"--labels", "examples/quality/"+check.prefix+"labels.json")
		external, err := command(qualityProgram, externalArgs...)
		if err != nil || !bytes.Equal(result, external) {
			return fmt.Errorf("packaged and embedded quality fixtures differ")
		}
		failureArgs := append(append([]string{}, check.args...), "--min-source-coverage", check.failedCoverage)
		failed, err := command(qualityProgram, failureArgs...)
		var failure struct {
			Passed bool `json:"passed"`
		}
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.ExitCode() != 1 || json.Unmarshal(failed, &failure) != nil || failure.Passed {
			return fmt.Errorf("packaged quality gate failed to return a failure report and nonzero exit")
		}
	}
	return nil
}

// The installed command must also provision a separately registered workspace.
// Every value in this registration is synthetic exercise material.
func smokeFieldProvision(root string, command func(string, ...string) ([]byte, error)) error {
	now := time.Now().UTC()
	scope := map[string]string{"environment": "development", "connector": "owned-demo"}
	start, expires := now.Add(-time.Minute), now.Add(time.Hour)
	registration := map[string]any{
		"schema": "catchclaw.runtime-field-registration/v1", "authorization_ref": "synthetic-package-approval",
		"tenant_id": "package-demo", "region": "local-test", "max_source_age_seconds": 300, "max_audit_entries": 100,
		"enable_field_workspace": true,
		"sources": []map[string]any{{"source_id": "directory", "schema": "catchclaw.agent-directory-export/v1", "scope": scope,
			"authority_ref": "synthetic-directory-approval", "not_before": start, "expires_at": expires}},
		"consumers": []map[string]any{{"consumer_id": "reviewer", "scopes": []map[string]string{scope},
			"capabilities": []string{"status", "operations"}, "not_before": start, "expires_at": expires}},
	}
	data, err := json.Marshal(registration)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "field-registration.json"), data, 0o600); err != nil {
		return err
	}
	result, err := command(runtimeProgram, "--init-field", "field-workspace", "--registration", "field-registration.json")
	if err != nil {
		return fmt.Errorf("packaged field initialization failed: %w", err)
	}
	var workspace struct {
		Mode string `json:"mode"`
	}
	if json.Unmarshal(result, &workspace) != nil || workspace.Mode != "field" {
		return fmt.Errorf("packaged field initialization returned unexpected result")
	}
	for _, relative := range []string{"config.json", "credentials/index.json", "state/runtime-events.db", "state/runtime-control.db"} {
		info, err := os.Stat(filepath.Join(root, "field-workspace", filepath.FromSlash(relative)))
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("packaged field initialization missing %s", relative)
		}
	}
	return nil
}
