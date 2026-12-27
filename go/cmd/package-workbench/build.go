package main

import (
	"bytes"
	"debug/buildinfo"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Fix build flags and CPU baselines even if the developer has configured a
// different host default. Dependency resolution still respects GOPROXY.
func (t target) goTool(args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOOS="+t.system, "GOARCH="+t.arch,
		"CGO_ENABLED=0", "GOAMD64=v1", "GOARM64=v8.0", "GOFLAGS=", "GOEXPERIMENT=",
		"GOWORK=off", "GOTOOLCHAIN=local")
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	raw, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s: %w\n%s", args[0], err, diagnostics.String())
	}
	return strings.TrimSpace(string(raw)), nil
}

func assemble(t target, out string, smoke bool) ([]byte, error) {
	return assembleWithGuide(t, out, smoke, true)
}

func assembleWithGuide(t target, out string, smoke, guided bool) ([]byte, error) {
	files, err := t.notices()
	if err != nil {
		return nil, err
	}
	scratch, err := os.MkdirTemp(out, ".workbench-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(scratch)
	binary := filepath.Join(scratch, t.executable())
	defer os.Remove(binary)
	if _, err := t.goTool("build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", binary, "./cmd/"+program); err != nil {
		return nil, err
	}
	payload, err := os.ReadFile(binary)
	if err != nil {
		return nil, err
	}
	if err := t.verifyBinary(payload, files); err != nil {
		return nil, err
	}
	files[t.executable()] = member{payload, 0o755}
	files[t.launcher()] = member{t.script(), 0o755}
	files["README.txt"] = member{t.guide(guided), 0o644}
	archive, err := t.archive(files)
	if err != nil {
		return nil, err
	}
	extracted, err := t.check(archive, files)
	if err != nil {
		return nil, err
	}
	if smoke {
		if err := os.WriteFile(binary, extracted, 0o755); err != nil {
			return nil, err
		}
		if err := smokeTest(binary); err != nil {
			return nil, err
		}
	}
	return archive, nil
}

func (t target) verifyBinary(raw []byte, files bundle) error {
	return t.verifyBinaryFor(raw, files, entry)
}

func (t target) verifyBinaryFor(raw []byte, files bundle, expectedEntry string) error {
	info, err := buildinfo.Read(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	settings := map[string]string{}
	for _, kv := range info.Settings {
		if strings.HasPrefix(kv.Key, "vcs") {
			return fmt.Errorf("unexpected version control stamp")
		}
		settings[kv.Key] = kv.Value
	}
	if info.Path != expectedEntry || info.Main.Path != module || settings["GOOS"] != t.system || settings["GOARCH"] != t.arch || settings["CGO_ENABLED"] != "0" || settings["-trimpath"] != "true" {
		return fmt.Errorf("unexpected entry point or build settings")
	}
	for _, dep := range info.Deps {
		if _, ok := files["licenses/"+dep.Path+"/LICENSE"]; !ok || dep.Replace != nil {
			return fmt.Errorf("missing license or unexpected replacement for %s", dep.Path)
		}
	}
	return nil
}

// Check the actual target-specific dependency closure. The package includes
// only the workbench entry point, enterprise logic and shared evidence code.
func moduleDirectories(list string) (map[string]string, error) {
	return moduleDirectoriesFor(list, entry)
}

func moduleDirectoriesFor(list, expectedEntry string) (map[string]string, error) {
	dirs := map[string]string{}
	found := false
	for _, line := range strings.Split(list, "\n") {
		parts := strings.SplitN(strings.TrimSuffix(line, "\r"), "|", 3)
		if len(parts) == 3 {
			name, dir := parts[1], parts[2]
			if name == "." || !fs.ValidPath(name) || strings.ContainsAny(name, "\\:") || !filepath.IsAbs(dir) {
				return nil, fmt.Errorf("invalid dependency metadata")
			}
			if previous, ok := dirs[name]; ok && previous != dir {
				return nil, fmt.Errorf("inconsistent directory for %s", name)
			}
			dirs[name] = dir
			continue
		}
		if len(parts) != 1 {
			return nil, fmt.Errorf("invalid local dependency metadata")
		}
		switch pkg := parts[0]; {
		case pkg == expectedEntry:
			found = true
		case strings.HasPrefix(pkg, module+"/internal/enterprise/"):
		case pkg == module+"/internal/buildinfo" && expectedEntry == module+"/cmd/"+qualityProgram:
		case pkg == module+"/pkg/catchclaw/acceptance", pkg == module+"/pkg/catchclaw/attestation", pkg == module+"/pkg/catchclaw/evidence":
		case pkg == module+"/pkg/catchclaw/statistics": // Wilson intervals for paired workflow reviews.
		default:
			return nil, fmt.Errorf("unexpected local dependency %q", pkg)
		}
	}
	if !found {
		return nil, fmt.Errorf("expected entry point missing")
	}
	return dirs, nil
}

func (t target) notices() (bundle, error) {
	return t.noticesFor([]string{program})
}

func (t target) noticesFor(programs []string) (bundle, error) {
	dirs := make(map[string]string)
	for _, name := range programs {
		list, err := t.goTool("list", "-mod=readonly", "-deps", "-f", `{{if not .Standard}}{{.ImportPath}}{{if not .Module.Main}}|{{.Module.Path}}|{{.Module.Dir}}{{end}}{{end}}`, "./cmd/"+name)
		if err != nil {
			return nil, err
		}
		dependencies, err := moduleDirectoriesFor(list, module+"/cmd/"+name)
		if err != nil {
			return nil, err
		}
		for dep, dir := range dependencies {
			if previous, ok := dirs[dep]; ok && previous != dir {
				return nil, fmt.Errorf("inconsistent directory for %s", dep)
			}
			dirs[dep] = dir
		}
	}
	goRoot, err := t.goTool("env", "GOROOT")
	if err != nil {
		return nil, err
	}
	dirs["go"] = goRoot
	files := bundle{}
	read := func(dir, name, destination string) error {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		files[destination] = member{bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), 0o644}
		return nil
	}
	for _, name := range []string{"LICENSE", "LEGAL.md"} {
		if err := read("..", name, name); err != nil {
			return nil, err
		}
	}
	for name, dir := range dirs {
		prefix := "licenses/" + name + "/"
		if err := read(dir, "LICENSE", prefix+"LICENSE"); err != nil {
			return nil, err
		}
		if err := read(dir, "NOTICE", prefix+"NOTICE"); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	return files, nil
}
