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

// This fixed registry is deliberately separate from the general CLI. It
// includes the supported local defensive tools, and never scans cmd/.
var suitePrograms = []string{program, runtimeProgram, connectorProgram}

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
