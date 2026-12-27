// Command package-workbench produces local workbench and defensive suite archives.
// Run from the go module directory. No general CLI binary is built or copied.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

const (
	program = "catchclaw-workbench"
	module  = "github.com/Coff0xc/catchclaw/go"
	entry   = module + "/cmd/" + program
)

type target struct{ system, arch string }

var platforms = []target{
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"linux", "amd64"}, {"linux", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
}

func (t target) label() string  { return t.system + "-" + t.arch }
func (t target) folder() string { return program + "-" + t.label() }
func (t target) executable() string {
	if t.system == "windows" {
		return program + ".exe"
	}
	return program
}
func (t target) host() bool { return t.system == runtime.GOOS && t.arch == runtime.GOARCH }

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, output, diagnostics io.Writer) error {
	if len(args) > 0 && (args[0] == "offline-demo" || args[0] == "offline-stage") {
		return offlineCommand(args, output, diagnostics)
	}
	if len(args) > 0 && args[0] == "suite" {
		return packageTargets("package-workbench suite", args[1:], output, diagnostics, "../dist/suite", suiteFolder, assembleSuite)
	}
	return packageTargets("package-workbench", args, output, diagnostics, "../dist/workbench", target.folder, assemble)
}

func packageTargets(command string, args []string, output, diagnostics io.Writer, defaultOut string, folder func(target) string, build func(target, string, bool) ([]byte, error)) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	dir := flags.String("out", defaultOut, "Directory for ZIP files and SHA256SUMS")
	selected := flags.String("target", "all", "all or one platform, for example windows-arm64")
	repeat := flags.Bool("check-repeat", false, "Build each archive twice in separate directories and compare all bytes")
	smoke := flags.Bool("smoke", false, "Check the packaged host executable with no browser launch")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *dir == "" {
		return fmt.Errorf("expected flags and a nonempty output directory")
	}
	var targets []target
	host := false
	for _, t := range platforms {
		if *selected == "all" || *selected == t.label() {
			targets = append(targets, t)
			host = host || t.host()
		}
	}
	if len(targets) == 0 {
		return fmt.Errorf("unsupported target %q", *selected)
	}
	if *smoke && !host {
		return fmt.Errorf("--smoke needs a matching host platform")
	}
	out, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	var sums bytes.Buffer
	for _, t := range targets {
		fmt.Fprintf(diagnostics, "Building %s\n", t.label())
		data, err := build(t, out, *smoke && t.host())
		if err != nil {
			return fmt.Errorf("%s: %w", t.label(), err)
		}
		if *repeat {
			second, err := build(t, out, false)
			if err != nil {
				return fmt.Errorf("%s repeat: %w", t.label(), err)
			}
			if !bytes.Equal(data, second) {
				return fmt.Errorf("%s: repeated package differed", t.label())
			}
		}
		name := folder(t) + ".zip"
		if err := publish(out, name, data); err != nil {
			return err
		}
		checksum(&sums, name, data)
	}
	if err := publish(out, "SHA256SUMS", sums.Bytes()); err != nil {
		return err
	}
	_, err = sums.WriteTo(output)
	return err
}

func publish(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, ".pack-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Chmod(0o644), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}
