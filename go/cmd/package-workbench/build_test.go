package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A temporary copy of this test executable plays the role of the workbench.
// Record the launcher's real arguments without launching a browser.
func TestMain(m *testing.M) {
	if os.Getenv("CATCHCLAW_TEST_PACKAGE_CHILD") == "1" {
		fmt.Print(strings.Join(os.Args[1:], "|"))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestLauncherWithSpacesAndUnicode(t *testing.T) {
	host := target{runtime.GOOS, runtime.GOARCH}
	original, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "本地 工作台 & Demo!")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, host.executable())
	if err := os.WriteFile(binary, data, 0o755); err != nil {
		t.Fatal(err)
	}
	launcher := filepath.Join(dir, host.launcher())
	if err := os.WriteFile(launcher, host.script(), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launcher)
	cmd.Dir = t.TempDir()
	if host.system == "windows" {
		cmd = exec.CommandContext(ctx, "cmd.exe", "/d", "/c", host.launcher())
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(), "CATCHCLAW_TEST_PACKAGE_CHILD=1")
	output, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(output)) != "--open" {
		t.Fatalf("launcher %v output %q", err, output)
	}
}

func TestDependencyBoundary(t *testing.T) {
	dir := t.TempDir()
	lines := entry + "\n" + module + "/internal/enterprise/workbench\n" + module + "/pkg/catchclaw/evidence\n" + module + "/pkg/catchclaw/acceptance\n" + module + "/pkg/catchclaw/attestation\n" +
		module + "/pkg/catchclaw/statistics\n" +
		"example.org/foo/import|example.org/foo|" + dir
	dirs, err := moduleDirectories(lines)
	if err != nil || len(dirs) != 1 || dirs["example.org/foo"] != dir {
		t.Fatal(dirs, err)
	}
	for _, line := range []string{
		module + "/internal/enterprise/workbench",
		entry + "\n" + module + "/internal/cli",
		entry + "\n" + module + "/internal/core",
		entry + "\n" + module + "/pkg/catchclaw/statistics/extra",
		entry + "\n" + module + "/pkg/catchclaw/statistics2",
		entry + "\n" + module + "/pkg/catchclaw",
		entry + "\n" + module + "/cmd/package-workbench",
		entry + "\nexternal|../elsewhere|" + dir,
		entry + "\nexternal|module|relative",
		lines + "\nexternal|example.org/foo|" + t.TempDir(),
	} {
		if _, err := moduleDirectories(line); err == nil {
			t.Fatal("invalid dependency set", line)
		}
	}
	if err := platforms[0].verifyBinary([]byte("unrelated"), bundle{}); err == nil {
		t.Fatal("non-Go program accepted")
	}
}

func TestOnlyLoopbackHome(t *testing.T) {
	good := "CatchClaw workbench: http://127.0.0.1:23456/"
	if home, err := localAddress(good + "\r\n"); err != nil || home != "http://127.0.0.1:23456/" {
		t.Fatal(home, err)
	}
	for _, v := range []string{good + "redirect", strings.Replace(good, "127.0.0.1", "localhost", 1), strings.Replace(good, "23456", "0", 1), strings.Replace(good, "23456", "65536", 1), strings.Replace(good, "23456", "23456@example.invalid", 1), "arbitrary"} {
		if _, err := localAddress(v); err == nil {
			t.Fatal("invalid listener accepted", v)
		}
	}
}

func TestBuilderFlagsAndOutput(t *testing.T) {
	var log bytes.Buffer
	if err := run([]string{"--help"}, io.Discard, &log); !errors.Is(err, flag.ErrHelp) || !strings.Contains(log.String(), "check-repeat") {
		t.Fatal("missing usage", err)
	}
	for _, args := range [][]string{{"--target", "bad"}, {"extra"}, {"--out", ""}, {"--unknown"}} {
		if err := run(args, io.Discard, io.Discard); err == nil {
			t.Fatal("invalid flags accepted", args)
		}
	}
	for _, target := range platforms {
		if !target.host() {
			if err := run([]string{"--target", target.label(), "--smoke"}, io.Discard, io.Discard); err == nil {
				t.Fatal("foreign target smoke test accepted")
			}
			break
		}
	}
	dir := t.TempDir()
	const name = "SHA256SUMS"
	for _, content := range []string{"first", "second"} {
		if err := publish(dir, name, []byte(content)); err != nil {
			t.Fatal(err)
		}
		actual, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(actual) != content {
			t.Fatal(err, string(actual))
		}
	}
	list, err := os.ReadDir(dir)
	if err != nil || len(list) != 1 || list[0].Name() != name {
		t.Fatal("unexpected publication leftovers", err)
	}
}

// The package workflow opts into this real build. Keep ordinary library
// tests independent of a second installed Go toolchain invocation.
func TestNativePackage(t *testing.T) {
	if os.Getenv("CATCHCLAW_PACKAGE_INTEGRATION") != "1" {
		t.Skip("set CATCHCLAW_PACKAGE_INTEGRATION=1 for the native build and loopback check")
	}
	t.Chdir("../..")
	host := target{runtime.GOOS, runtime.GOARCH}
	out := filepath.Join(t.TempDir(), "工作台 Package")
	var sums bytes.Buffer
	if err := run([]string{"--out", out, "--target", host.label(), "--check-repeat", "--smoke"}, &sums, os.Stderr); err != nil {
		t.Fatal(err)
	}
	name := host.folder() + ".zip"
	raw, err := os.ReadFile(filepath.Join(out, name))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(out, "SHA256SUMS"))
	if err != nil || !bytes.Equal(manifest, sums.Bytes()) || string(manifest) != fmt.Sprintf("%x  %s\n", sha256.Sum256(raw), name) {
		t.Fatal("external archive checksum changed", err)
	}
	list, err := os.ReadDir(out)
	if err != nil || len(list) != 2 {
		t.Fatal("unexpected package output", err, list)
	}
}
