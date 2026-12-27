package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSuiteArchiveAndGuide(t *testing.T) {
	for _, target := range platforms {
		t.Run(target.label(), func(t *testing.T) {
			files := bundle{"README.txt": {target.suiteGuide(), 0o644}, target.launcher(): {target.script(), 0o755}}
			for _, command := range suitePrograms {
				name := target.suiteExecutable(command)
				files[name] = member{[]byte(command), 0o755}
				if !strings.Contains(string(files["README.txt"].data), name) {
					t.Fatal("binary missing from guide", name)
				}
			}
			guide := string(files["README.txt"].data)
			for _, option := range []string{"--init-field", "--registration", "--init-demo", "--exercise-demo", "--serve-demo", "--review", "examples/quality", "--asset-catalog", "examples/asset-catalog", "--format html", "examples/supply-review", "examples/perimeter-review", "127.0.0.1:8080", "manifest.json", "SHA256SUMS.txt", "Ctrl+C"} {
				if !strings.Contains(guide, option) {
					t.Fatal("missing operations instruction", option)
				}
			}
			folder := suiteFolder(target)
			archive, err := archiveBundle(folder, files)
			if err != nil {
				t.Fatal(err)
			}
			repeat, err := archiveBundle(folder, files)
			if err != nil || !bytes.Equal(archive, repeat) {
				t.Fatal("nondeterministic suite", err)
			}
			if _, err := checkArchive(archive, folder, files); err != nil {
				t.Fatal(err)
			}
			files[target.suiteExecutable(runtimeProgram)] = member{[]byte("replaced"), 0o755}
			if _, err := checkArchive(archive, folder, files); err == nil {
				t.Fatal("modified runtime accepted")
			}
		})
	}
}

func TestSuiteDependencyBoundary(t *testing.T) {
	for _, command := range suitePrograms {
		selected := module + "/cmd/" + command
		list := selected + "\n" + module + "/internal/enterprise/ingest"
		if _, err := moduleDirectoriesFor(list, selected); err != nil {
			t.Fatal(err)
		}
		_, versionErr := moduleDirectoriesFor(list+"\n"+module+"/internal/buildinfo", selected)
		if (command == qualityProgram) != (versionErr == nil) {
			t.Fatal("unexpected build version dependency permission", command, versionErr)
		}
		for _, unexpected := range []string{module + "/internal/core", module + "/internal/cli", module, module + "/cmd/package-workbench"} {
			if _, err := moduleDirectoriesFor(list+"\n"+unexpected, selected); err == nil {
				t.Fatal("unexpected package accepted", unexpected)
			}
		}
	}
}

func TestNativeSuite(t *testing.T) {
	if os.Getenv("CATCHCLAW_SUITE_INTEGRATION") != "1" {
		t.Skip("set CATCHCLAW_SUITE_INTEGRATION=1 to build and run the packaged tools")
	}
	t.Chdir("../..")
	host := target{runtime.GOOS, runtime.GOARCH}
	out := filepath.Join(t.TempDir(), "套件 Package")
	var sums bytes.Buffer
	if err := run([]string{"suite", "--out", out, "--target", host.label(), "--check-repeat", "--smoke"}, &sums, os.Stderr); err != nil {
		t.Fatal(err)
	}
	name := suiteFolder(host) + ".zip"
	raw, err := os.ReadFile(filepath.Join(out, name))
	if err != nil {
		t.Fatal(err)
	}
	if sums.String() != fmt.Sprintf("%x  %s\n", sha256.Sum256(raw), name) {
		t.Fatal("suite archive checksum mismatch")
	}
	reader, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	files := bundle{}
	for _, entry := range reader.File {
		stream, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(stream)
		if closeErr := stream.Close(); err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
		files[strings.TrimPrefix(entry.Name, suiteFolder(host)+"/")] = member{data, entry.Mode()}
	}
	var manifest suiteManifest
	if err := json.Unmarshal(files["manifest.json"].data, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Schema != "catchclaw.suite-release/v1" || manifest.Version == "" || manifest.Target != host.label() || manifest.Toolchain == "" || len(manifest.Binaries) != len(suitePrograms) {
		t.Fatal("suite manifest changed", manifest)
	}
	for i, binary := range manifest.Binaries {
		if binary.Command != suitePrograms[i] || binary.Path != host.suiteExecutable(binary.Command) {
			t.Fatal("unexpected program identity", binary)
		}
		item := files[binary.Path]
		if item.mode.Perm() != 0o755 || binary.Size == 0 || len(item.data) != binary.Size || fmt.Sprintf("%x", sha256.Sum256(item.data)) != binary.SHA256 {
			t.Fatal("unexpected binary contents", binary.Path)
		}
	}
	for _, file := range []string{"LICENSE", "LEGAL.md", "licenses/go/LICENSE", "examples/cases/workspace.json", "examples/otlp/traces.otlp.json",
		"examples/quality/corpus.json", "examples/quality/labels.json", "examples/quality/review-corpus.json", "examples/quality/review-labels.json",
		"examples/asset-catalog/policy.json", "examples/asset-catalog/kubernetes.json", "examples/asset-catalog/kubernetes-registration.json",
		"examples/asset-catalog/docker.json", "examples/asset-catalog/docker-registration.json", "examples/asset-catalog/ollama.json", "examples/asset-catalog/ollama-registration.json", "examples/asset-catalog/ollama-policy.json",
		"examples/asset-catalog/mcp-policy.json", "examples/asset-catalog/vscode-mcp.json", "examples/asset-catalog/vscode-mcp-registration.json", "examples/asset-catalog/copilot-mcp.json", "examples/asset-catalog/copilot-mcp-registration.json",
		"examples/supply-review/registration.json", "examples/supply-review/evidence.json", "examples/perimeter-review/registration.json", "examples/perimeter-review/evidence.json", "SHA256SUMS"} {
		if len(files[file].data) == 0 {
			t.Fatal("missing suite member", file)
		}
	}
}
